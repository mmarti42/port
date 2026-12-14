#include "ranger/java_lookbehind.hpp"
#include "ranger/java_ci_reference.hpp"
#include "ranger/java_canonical.hpp"
#include "ranger/java_grapheme.hpp"
#include "ranger/java_predicate.hpp"

#include <unicode/utf8.h>
#include <algorithm>
#include <charconv>
#include <functional>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ranger::java_text {

using Case = JavaCIReference::Mode;
enum Flag : unsigned { insensitive=1, unicodeCase=2, unicodeClass=4, multiline=8, dotall=16, unixLines=32, comments=64, canonical=128 };

struct CapturingLookbehind::Node {
    enum Kind {
        sequence,
        alternatives,
        group,
        literal,
        dot,
        charSet,
        grapheme,
        graphemeBoundary,
        wordBoundary,
        previousEnd,
        lineBreak,
        startAnchor,
        endAnchor,
        absoluteEnd,
        reference,
        ahead,
        behind,
        atomic,
        repeat
    };
    Kind kind = sequence;
    std::vector<Node> children;
    std::shared_ptr<const icu::RegexPattern> canonicalSet;
    std::shared_ptr<const icu::RegexPattern> scalarSet;
    Case mode = Case::exact;
    unsigned flags = 0;
    int data = 0, least = 0, most = 0;
    bool negative = false, lazy = false, possessive = false, simpleGreedy = false;
    bool supplementary = false, optional = false, unreachable = false, independentBody = false;
    bool memoizeFailures = false;
};

namespace {
using Node = CapturingLookbehind::Node;
using View = std::string_view;
struct Unhandled {};
struct Bounds {};

bool letter(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
bool digit(char c) { return c >= '0' && c <= '9'; }
bool predicate(const Node& n) { return n.kind == Node::literal || n.kind == Node::dot || n.kind == Node::charSet; }

bool fixedSpelling(const Node& n) {
    if (predicate(n))
        return !n.canonicalSet;
    if (n.kind != Node::group && n.kind != Node::sequence && !(n.kind == Node::repeat && n.least == n.most))
        return false;
    return std::all_of(n.children.begin(), n.children.end(), fixedSpelling);
}

struct Width {
    int minimum = 0, maximum = 0;
    bool deterministic = true, valid = true;
};

int wrappingAdd(int a, int b) {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
}

bool deterministicBody(const Node& n) {
    switch (n.kind) {
    case Node::sequence:
    case Node::group:
    case Node::atomic:
        return std::all_of(n.children.begin(),n.children.end(),deterministicBody);
    case Node::repeat:
        return n.least == n.most && deterministicBody(n.children.front());
    case Node::lineBreak:
    case Node::grapheme:
    case Node::alternatives:
        return false;
    default:
        return !n.canonicalSet;
    }
}

// Start studies a linked JDK node chain for its minimum search length.
// Loop.study stops there without visiting its body or its successor.
bool studyMinimum(const Node& n, int& minimum) {
    switch (n.kind) {
    case Node::sequence:
    case Node::group:
        for (const auto& child : n.children)
            if (!studyMinimum(child,minimum)) return false;
        return true;
    case Node::alternatives: {
        int shortest = INT32_MAX;
        for (const auto& branch : n.children) {
            int width = 0;
            studyMinimum(branch,width);
            shortest = std::min(shortest,width);
        }
        minimum = wrappingAdd(minimum,shortest);
        return true;
    }
    case Node::repeat: {
        const auto& atom = n.children.front();
        if (atom.kind == Node::group && !n.independentBody && !n.optional) return false;
        int width = 0;
        studyMinimum(atom,width);
        const auto low = static_cast<std::int64_t>(width) * n.least + minimum;
        minimum = low > INT32_MAX ? 0x0fffffff : static_cast<int>(low);
        return true;
    }
    case Node::atomic: {
        int width = 0;
        studyMinimum(n.children.front(),width);
        minimum = wrappingAdd(minimum,width);
        return true;
    }
    case Node::literal:
    case Node::dot:
    case Node::charSet:
    case Node::grapheme:
    case Node::lineBreak:
        minimum = wrappingAdd(minimum,1);
        return true;
    default:
        return true;
    }
}

void study(const Node& n, Width& width) {
    if (n.canonicalSet) {
        // NFCCharProperty and XGrapheme both study as length 1..0.
        width.minimum = wrappingAdd(width.minimum, 1);
        width.deterministic = false;
        return;
    }
    switch (n.kind) {
    case Node::sequence:
        for (const auto& child : n.children)
            study(child, width);
        return;
    case Node::alternatives: {
        int minimum = INT32_MAX, maximum = -1;
        for (const auto& child : n.children) {
            Width branch;
            study(child, branch);
            minimum = std::min(minimum, branch.minimum);
            maximum = std::max(maximum, branch.maximum);
            width.valid &= branch.valid;
        }
        width.minimum = wrappingAdd(width.minimum, minimum);
        width.maximum = wrappingAdd(width.maximum, maximum);
        width.deterministic = false;
        return;
    }
    case Node::group:
    case Node::atomic:
        study(n.children.front(), width);
        return;
    case Node::grapheme:
        // JDK Pattern.XGrapheme.study increments only the minimum.
        width.minimum = wrappingAdd(width.minimum, 1);
        width.deterministic = false;
        return;
    case Node::reference:
        width.valid = false;
        return;
    case Node::behind:
    case Node::ahead:
    case Node::graphemeBoundary:
    case Node::startAnchor:
    case Node::endAnchor:
    case Node::absoluteEnd:
    case Node::wordBoundary:
    case Node::previousEnd:
        return;
    case Node::lineBreak:
        width.minimum = wrappingAdd(width.minimum, 1);
        width.maximum = wrappingAdd(width.maximum, 2);
        width.deterministic = false;
        return;
    case Node::repeat: {
        Width atom;
        study(n.children.front(), atom);
        width.valid &= atom.valid;
        if (n.children.front().kind == Node::group && !atom.deterministic && !n.possessive && !n.optional)
            width.valid = false; // JDK Loop.study has an indeterminate maximum.
        const auto low = static_cast<std::int64_t>(atom.minimum) * n.least;
        const auto high = static_cast<std::int64_t>(atom.maximum) * n.most;
        if (low > INT32_MAX)
            throw Unhandled{};
        if (high > INT32_MAX) {
            if (!n.simpleGreedy && !n.optional && static_cast<std::int32_t>(high) < 0)
                width.valid = false;
            else
                throw Unhandled{};
        }
        if (!n.simpleGreedy && !n.optional && high + width.maximum > INT32_MAX)
            width.valid = false;
        width.minimum = wrappingAdd(width.minimum, static_cast<int>(low));
        width.maximum = wrappingAdd(width.maximum, static_cast<int>(high));
        width.deterministic &= atom.deterministic && n.least == n.most;
        return;
    }
    default:
        width.minimum = wrappingAdd(width.minimum, 1);
        width.maximum = wrappingAdd(width.maximum, 1);
    }
}

class Parser {
  public:
    explicit Parser(View source) : source_(source) {
        canonical_ = source.substr(0, 4) == "(?c)";
        if (canonical_)
            pos_ = 4;
    }
    std::map<std::string, int> names;
    int captures = 0;
    bool valid = true, supplementary = false;
    Node parse() {
        auto result = alternatives(canonical_ ? static_cast<unsigned>(canonical) : 0u, 0);
        if (pos_ != source_.size())
            throw Unhandled{};
        return result;
    }

  private:
    View source_;
    std::size_t pos_ = 0;
    bool canonical_ = false;
    char peek() const { return pos_ < source_.size() ? source_[pos_] : '\0'; }
    bool eat(char ch) {
        if (peek() != ch)
            return false;
        ++pos_;
        return true;
    }

    int scalar() {
        if (pos_+2 < source_.size() && static_cast<unsigned char>(source_[pos_]) == 0xed &&
            (static_cast<unsigned char>(source_[pos_+1]) & 0xe0) == 0xa0) {
            const auto cp = 0xd000 | ((source_[pos_+1] & 63) << 6) | (source_[pos_+2] & 63);
            pos_ += 3;
            supplementary = true;
            return cp;
        }
        UChar32 cp;
        U8_NEXT(source_.data(), pos_, source_.size(), cp);
        if (cp < 0)
            throw Unhandled{};
        supplementary |= cp > 0xffff;
        return cp;
    }

    int hexadecimal(std::size_t end) {
        if (end > source_.size() || end == pos_) throw Unhandled{};
        int cp = -1;
        const auto result = std::from_chars(source_.data()+pos_,source_.data()+end,cp,16);
        if (result.ec != std::errc{} || result.ptr != source_.data()+end || cp < 0 || cp > 0x10ffff) throw Unhandled{};
        pos_ = end;
        return cp;
    }

    int escapedScalar(char code) {
        int cp;
        if (code == 'u') {
            cp = hexadecimal(pos_+4);
            if (U16_IS_LEAD(cp) && source_.substr(pos_,2) == "\\u") {
                const auto save = pos_;
                pos_ += 2;
                const auto second = hexadecimal(pos_+4);
                if (U16_IS_TRAIL(second)) cp = U16_GET_SUPPLEMENTARY(cp,second);
                else pos_ = save;
            }
        } else if (code == 'x' && peek() != '{') cp = hexadecimal(pos_+2);
        else {
            if (!eat('{')) throw Unhandled{};
            const auto close = source_.find('}',pos_);
            if (close == source_.npos) throw Unhandled{};
            if (code == 'x') cp = hexadecimal(close);
            else {
                cp = javaNamedCodePoint(std::string(source_.substr(pos_,close-pos_)));
                if (cp < 0) throw Unhandled{};
            }
            pos_ = close+1;
        }
        supplementary |= U16_IS_SURROGATE(cp) || cp > 0xffff;
        return cp;
    }

    std::string propertyName() {
        if (!eat('{')) {
            if (pos_ == source_.size()) throw Unhandled{};
            return std::string(1,source_[pos_++]);
        }
        const auto close = source_.find('}',pos_);
        if (close == source_.npos) throw Unhandled{};
        const auto name = std::string(source_.substr(pos_,close-pos_));
        pos_ = close+1;
        return name;
    }

    void characterSet(Node& node, std::size_t open, bool unicodeProperties = false) {
        const auto atom = std::string(source_.substr(open,pos_-open));
        auto predicate = javaCharacterPredicate(atom,node.mode != Case::exact,node.mode == Case::unicode,
                                                node.flags & unicodeClass, node.flags & comments);
        if (!predicate) throw Unhandled{};
        node.kind = Node::charSet;
        if (node.flags & canonical) node.canonicalSet = std::move(predicate);
        else node.scalarSet = std::move(predicate);
        supplementary |= unicodeProperties;
    }

    int number() {
        int out;
        auto end = source_.data() + source_.size();
        auto parsed = std::from_chars(source_.data() + pos_, end, out);
        if (parsed.ec != std::errc{})
            throw Unhandled{};
        pos_ = static_cast<std::size_t>(parsed.ptr - source_.data());
        return out;
    }

    std::string name() {
        auto start = pos_;
        if (!letter(peek()))
            throw Unhandled{};
        while (letter(peek()) || digit(peek()))
            ++pos_;
        auto result = std::string(source_.substr(start, pos_ - start));
        if (!eat('>'))
            throw Unhandled{};
        return result;
    }

    void skipComments(unsigned flags) {
        if (!(flags & comments)) return;
        while (pos_ < source_.size()) {
            if (View(" \t\r\n\v\f").find(peek()) != View::npos) { ++pos_; continue; }
            if (peek() != '#') break;
            do {
                UChar32 cp;
                U8_NEXT(source_.data(),pos_,source_.size(),cp);
                if (cp == '\n' || (!(flags & unixLines) && (cp == '\r' || cp == 0x85 || cp == 0x2028 || cp == 0x2029)))
                    break;
            } while (pos_ < source_.size());
        }
    }

    Node alternatives(unsigned flags, int depth) {
        if (depth > 48)
            throw Unhandled{};
        Node branches{Node::alternatives};
        do {
            Node seq;
            skipComments(flags);
            while (pos_ < source_.size() && peek() != ')' && peek() != '|') {
                Node atom = one(flags, depth);
                skipComments(flags);
                seq.children.push_back(quantify(std::move(atom)));
                skipComments(flags);
            }
            branches.children.push_back(std::move(seq));
        } while (eat('|'));
        if (branches.children.size() == 1)
            return std::move(branches.children.front());
        return branches;
    }

    Node one(unsigned& flags, int depth) {
        Node n;
        n.flags = flags;
        n.mode = !(flags & insensitive) ? Case::exact : (flags & unicodeCase) ? Case::unicode : Case::ascii;
        if (eat('(')) {
            n.kind = Node::group;
            unsigned nested = flags;
            int capture = -1;
            if (eat('?')) {
                if (eat('<')) {
                    if (peek() == '=' || peek() == '!') {
                        n.kind = Node::behind;
                        n.negative = source_[pos_++] == '!';
                    } else {
                        const auto label = name();
                        capture = ++captures;
                        if (!names.emplace(label, capture).second)
                            throw Unhandled{};
                    }
                } else if (peek() == '=' || peek() == '!') {
                    n.kind = Node::ahead;
                    n.negative = source_[pos_++] == '!';
                } else if (eat('>'))
                    n.kind = Node::atomic;
                else if (!eat(':')) {
                    constexpr char keys[] = "iuUmsdxc";
                    constexpr unsigned bits[] = {insensitive,unicodeCase,unicodeClass|unicodeCase,multiline,
                                                 dotall,unixLines,comments,canonical};
                    bool removing = false, seen = false;
                    while (true) {
                        if (!removing && eat('-')) { removing = true; continue; }
                        const auto index = View(keys).find(peek());
                        if (index == View::npos) break;
                        if (removing) nested &= ~bits[index]; else nested |= bits[index];
                        ++pos_;
                        seen = true;
                    }
                    if (!seen) throw Unhandled{};
                    if (eat(')')) {
                        flags = nested;
                        return Node{};
                    }
                    if (!eat(':'))
                        throw Unhandled{};
                }
            } else
                capture = ++captures;
            n.data = capture;
            const auto bodyStart = pos_;
            n.children.push_back(alternatives(nested, depth + 1));
            if (!eat(')'))
                throw Unhandled{};
            if (n.kind == Node::behind) {
                Width width;
                study(n.children.front(), width);
                valid &= width.valid;
                n.least = width.minimum;
                n.most = width.maximum;
                // OpenJDK chooses BehindS when the unparsed source from this
                // assertion contains a supplementary character.
                for (std::size_t i = bodyStart; i < source_.size(); ++i)
                    n.supplementary |= static_cast<unsigned char>(source_[i]) >= 0xf0 ||
                        (i+1 < source_.size() && static_cast<unsigned char>(source_[i]) == 0xed &&
                         (static_cast<unsigned char>(source_[i+1]) & 0xe0) == 0xa0);
                if (n.least < 0) {
                    if (!fixedSpelling(n.children.front()))
                        throw Unhandled{};
                    // This fixed spelling cannot fit into any Java String.
                    // Retain its group's numbering for references in later alternatives.
                    n.unreachable = true;
                }
            }
        } else if (eat('\\')) {
            n.kind = Node::reference;
            if (eat('X'))
                n.kind = Node::grapheme;
            else if (eat('A')) n.kind = Node::startAnchor;
            else if (eat('Z')) n.kind = Node::endAnchor;
            else if (eat('z')) n.kind = Node::absoluteEnd;
            else if (eat('Q')) {
                n.kind = Node::sequence;
                while (pos_ < source_.size() && source_.substr(pos_,2) != "\\E") {
                    Node literal{Node::literal};
                    literal.data = scalar();
                    literal.mode = n.mode;
                    n.children.push_back(std::move(literal));
                }
                if (pos_ < source_.size()) pos_ += 2;
                if (n.children.size() == 1) return std::move(n.children.front());
                if (pos_ < source_.size() && View("?*+{").find(peek()) != View::npos) throw Unhandled{};
            }
            else if (peek() == 'u' || peek() == 'x' || peek() == 'N') {
                n.kind = Node::literal;
                n.data = escapedScalar(source_[pos_++]);
            } else if (pos_ < source_.size() && View("wWdDhHsSvV").find(peek()) != View::npos) {
                const auto open = pos_-1;
                const auto ch = source_[pos_++];
                characterSet(n,open,(ch >= 'A' && ch <= 'Z') || ((n.flags & unicodeClass) && View("dws").find(ch) != View::npos));
            }
            else if (source_.substr(pos_,4) == "b{g}") {
                pos_ += 4;
                n.kind = Node::graphemeBoundary;
            } else if (peek() == 'b' || peek() == 'B') {
                n.kind = Node::wordBoundary;
                n.negative = source_[pos_++] == 'B';
            } else if (eat('G')) {
                n.kind = Node::previousEnd;
            } else if (eat('R')) {
                n.kind = Node::lineBreak;
            } else if (peek() && View("tnrfae").find(peek()) != View::npos) {
                constexpr int values[] = {'\t','\n','\r','\f',7,27};
                n.kind = Node::literal;
                n.data = values[View("tnrfae").find(source_[pos_++])];
            } else if (peek() && !letter(peek()) && !digit(peek()) && static_cast<unsigned char>(peek()) < 128) {
                n.kind = Node::literal;
                n.data = source_[pos_++];
            } else if (peek() == 'p' || peek() == 'P') {
                const auto open = pos_-1;
                const bool negative = source_[pos_++] == 'P';
                characterSet(n,open,javaPropertyStartsOnScalars(propertyName(),negative));
            } else if (eat('k') && eat('<')) {
                auto it = names.find(name());
                if (it == names.end())
                    throw Unhandled{};
                n.data = it->second;
            } else if (digit(peek()) && peek() != '0') {
                n.data = source_[pos_++] - '0';
                if (digit(peek()))
                    throw Unhandled{};
            } else
                throw Unhandled{};
        } else if (eat('^')) { n.kind = Node::startAnchor; n.data = '^'; }
        else if (eat('$')) { n.kind = Node::endAnchor; n.data = '$'; }
        else if (eat('.'))
            n.kind = Node::dot;
        else if (eat('[')) {
            const auto open = pos_ - 1;
            bool nonBmp = eat('^');
            int nested = 1;
            while (pos_ < source_.size() && nested) {
                if (eat(']')) --nested;
                else if (eat('[')) ++nested;
                else if (eat('\\')) {
                    if (pos_ == source_.size()) throw Unhandled{};
                    const auto code = source_[pos_++];
                    if (code == 'u' || code == 'x' || code == 'N') escapedScalar(code);
                    else if (View("DWHSV").find(code) != View::npos) nonBmp = true;
                    else if (code == 'p' || code == 'P') nonBmp |= javaPropertyStartsOnScalars(propertyName(),code == 'P');
                    else if (code == 'Q') throw Unhandled{};
                } else scalar();
            }
            if (nested) throw Unhandled{};
            characterSet(n,open,nonBmp);
        } else {
            if (View("^$\\()[]|.*+?{}").find(peek()) != View::npos) throw Unhandled{};
            n.kind = Node::literal;
            n.data = scalar();
        }
        return n;
    }

    Node quantify(Node atom) {
        if (pos_ == source_.size() || View("?*+{").find(peek()) == View::npos)
            return atom;
        const char q = source_[pos_++];
        Node n{Node::repeat};
        bool unbounded = q == '+' || q == '*';
        n.least = q == '+' ? 1 : 0;
        n.most = unbounded ? INT32_MAX : 1;
        if (q == '{') {
            n.least = n.most = number();
            if (eat(',')) {
                unbounded = peek() == '}';
                n.most = unbounded ? INT32_MAX : number();
            }
            if (!eat('}') || n.least > n.most)
                throw Unhandled{};
            if (n.least > 10000 && !predicate(atom))
                throw Unhandled{};
        }
        n.lazy = eat('?');
        n.possessive = !n.lazy && eat('+');
        n.optional = q == '?' && !n.possessive;
        const bool single = predicate(atom) && !atom.canonicalSet;
        n.simpleGreedy = unbounded && !n.lazy && !n.possessive && single;
        if (!single) {
            if (atom.kind == Node::group && !n.possessive && !n.optional)
                n.independentBody = deterministicBody(atom);
            else n.independentBody = atom.kind != Node::group || n.possessive;
        }
        n.children.push_back(std::move(atom));
        return n;
    }
};

struct Range {
    int start = -1, end = -1;
};
using Next = std::function<bool(int)>;

bool containsBackreference(const Node& n) {
    return n.kind == Node::reference || std::any_of(n.children.begin(),n.children.end(),containsBackreference);
}

void markMemoizedLoops(Node& n) {
    if (n.kind == Node::repeat && n.children.front().kind == Node::group) {
        // Pattern.group0 drops loops inside any quantified group from
        // topClosureNodes, even if the outer group does not get its own set.
        n.memoizeFailures = !n.optional && !n.independentBody && !n.lazy && n.most == INT32_MAX;
        return;
    }
    for (auto& child : n.children) markMemoizedLoops(child);
}

class Evaluation {
  public:
    const icu::UnicodeString& value;
    std::vector<Range> captures;
    bool supplementary;
    int last;
    int previous;
    std::vector<bool> words[2];
    unsigned depth = 0;
    std::unordered_map<const Node*,std::unordered_set<int>> failedPositions;

    bool run(const Node& n, int i, const Next& next) {
        if (depth > 240)
            throw std::invalid_argument("unsupported Java name-mapping pattern: lookbehind backtracking depth");
        struct Frame {
            unsigned& depth;
            explicit Frame(unsigned& d) : depth(d) { ++depth; }
            ~Frame() { --depth; }
        } frame(depth);
        switch (n.kind) {
        case Node::startAnchor:
            if (n.data != '^' || !(n.flags & multiline)) return i == 0 && next(i);
            return i < value.length() && (i == 0 || (lineTerminator(value[i-1],n.flags) &&
                   (value[i-1] != '\r' || value[i] != '\n'))) && next(i);
        case Node::previousEnd: return i == previous && next(i);
        case Node::wordBoundary: {
            const bool unicode = n.flags & unicodeClass;
            if (words[unicode].empty()) words[unicode] = javaWordBoundaries(value,unicode);
            return (words[unicode][i] != n.negative) && next(i);
        }
        case Node::lineBreak:
            if (i == value.length()) return false;
            if (value[i] == '\r' && i+1 < value.length() && value[i+1] == '\n' && next(i+2))
                return true;
            return ((value[i] >= '\n' && value[i] <= '\r') || value[i] == 0x85 || value[i] == 0x2028 ||
                    value[i] == 0x2029) && next(i+1);
        case Node::absoluteEnd: return i == value.length() && next(i);
        case Node::endAnchor: {
            if (i == value.length()) return next(i);
            if (!lineTerminator(value[i],n.flags)) return false;
            if (!(n.flags & unixLines) && value[i] == '\n' && i && value[i-1] == '\r') return false;
            const int end = i + (value[i] == '\r' && i+1 < value.length() && value[i+1] == '\n' ? 2 : 1);
            return ((n.data == '$' && (n.flags & multiline)) || end == value.length()) && next(i);
        }
        case Node::graphemeBoundary:
            if (i != 0 && i != value.length()) {
                if (U16_IS_LEAD(value[i-1]) && U16_IS_TRAIL(value[i])) return false;
                if (last >= value.length()) throw Bounds{};
                if (i < javaGraphemeAt(value,last)) return false;
            }
            return next(i);
        case Node::sequence:
            return sequence(n, 0, i, next);
        case Node::alternatives:
            for (const auto& branch : n.children)
                if (run(branch, i, next))
                    return true;
            return false;
        case Node::group: {
            if (n.data < 0)
                return run(n.children.front(), i, next);
            return run(n.children.front(), i, [&](int end) {
                const auto previous = captures[n.data];
                captures[n.data] = {i, end};
                if (next(end))
                    return true;
                captures[n.data] = previous;
                return false;
            });
        }
        case Node::atomic: {
            int end;
            return run(n.children.front(), i,
                       [&](int pos) {
                           last = end = pos;
                           return true;
                       }) &&
                   next(end);
        }
        case Node::ahead:
            return (run(n.children.front(), i, [&](int end) { last = end; return true; }) != n.negative) && next(i);
        case Node::behind: {
            if (n.unreachable)
                return n.negative && next(i);
            bool ok = false;
            int start = i - n.least;
            int from = std::max(0, wrappingAdd(i, static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(n.most))));
            if (n.supplementary) {
                const auto back = [&](int units) {
                    if (units == INT32_MIN)
                        return i;
                    const int count = std::clamp(units, -value.length(), value.length());
                    return i - std::abs(i - value.moveIndex32(i, count));
                };
                start = back(-n.least);
                from = std::max(0, back(static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(n.most))));
            }
            for (; start >= from; start = n.supplementary ? value.moveIndex32(start, -1) : start - 1) {
                if (run(n.children.front(), start, [&](int end) { return end == i; })) {
                    ok = true;
                    break;
                }
                if (start == from)
                    break;
            }
            return (ok != n.negative) && next(i);
        }
        case Node::reference: {
            if (n.data >= static_cast<int>(captures.size()))
                return false;
            const auto group = captures[n.data];
            const int width = group.end - group.start;
            if (group.start < 0 || width > value.length() - i)
                return false;
            if (n.mode == Case::exact) {
                if (value.compare(group.start, width, value, i, width) != 0)
                    return false;
            } else {
                int left = group.start, right = i;
                for (int k = 0; k < width; ++k) {
                    if (left >= value.length() || right >= value.length())
                        throw Bounds{};
                    const int a = codePoint(left), b = codePoint(right);
                    if (javaReferenceFold(a, n.mode) != javaReferenceFold(b, n.mode))
                        return false;
                    left += U16_LENGTH(a);
                    right += U16_LENGTH(b);
                }
            }
            return next(i + width);
        }
        case Node::repeat:
            return repeat(n, i, next);
        default: {
            if (n.canonicalSet) {
                if (i == value.length()) return false;
                const auto endpoints = canonicalLeafChoices(value,i,*n.canonicalSet);
                for (int k = endpoints.count; k-- > 0;)
                    if (next(endpoints.ends[k])) return true;
                return false;
            }
            auto end = consume(n, i);
            return end >= 0 && next(end);
        }
        }
    }

    int codePoint(int i) const {
        auto first = value[i];
        if (U16_IS_LEAD(first) && i + 1 < value.length() && U16_IS_TRAIL(value[i + 1]))
            return U16_GET_SUPPLEMENTARY(first, value[i + 1]);
        return first;
    }

  private:
    static bool lineTerminator(int cp, unsigned flags) {
        return cp == '\n' || (!(flags & unixLines) && (cp == '\r' || cp == 0x85 || cp == 0x2028 || cp == 0x2029));
    }

    bool sequence(const Node& n, std::size_t index, int i, const Next& next) {
        if (index == n.children.size())
            return next(i);
        return run(n.children[index], i, [&](int end) { return sequence(n, index + 1, end, next); });
    }

    int consume(const Node& n, int i) const {
        if (i >= value.length())
            return -1;
        if (n.kind == Node::grapheme)
            return javaGraphemeAt(value, i);
        const int cp = codePoint(i);
        if (n.scalarSet) {
            const icu::UnicodeString candidate(static_cast<UChar32>(cp));
            UErrorCode status = U_ZERO_ERROR;
            std::unique_ptr<icu::RegexMatcher> matcher(n.scalarSet->matcher(candidate,status));
            const bool yes = U_SUCCESS(status) && matcher->matches(status);
            if (U_FAILURE(status)) throw std::runtime_error(u_errorName(status));
            if (!yes) return -1;
        } else if (n.kind == Node::dot) {
            if (!(n.flags & dotall) && lineTerminator(cp,n.flags))
                return -1;
        } else {
            if (javaReferenceFold(n.data,n.mode) != javaReferenceFold(cp,n.mode))
                return -1;
        }
        return i + U16_LENGTH(cp);
    }

    bool repeat(const Node& n, int i, const Next& next) {
        const auto& atom = n.children.front();
        if (predicate(atom) && !atom.canonicalSet) {
            std::vector<int> ends{i};
            while (static_cast<int>(ends.size()) - 1 < n.most) {
                const int end = consume(atom, ends.back());
                if (end < 0)
                    break;
                ends.push_back(end);
            }
            int max = static_cast<int>(ends.size()) - 1;
            if (!n.simpleGreedy && max > 0 && (!n.lazy || max < n.least)) last = ends[max];
            if (max < n.least)
                return false;
            if (n.possessive)
                return next(ends.back());
            if (n.lazy) {
                for (int k = n.least; k <= max; ++k) {
                    if (k) last = ends[k];
                    if (next(ends[k]))
                        return true;
                }
            } else {
                for (int k = max; k >= n.least; --k)
                    if (next(ends[k]))
                        return true;
            }
            return false;
        }
        if (n.independentBody)
            return independentRepeat(n,atom,i,next);
        const std::function<bool(int, int)> step = [&](int pos, int count) {
            if (n.lazy && count >= n.least && next(pos))
                return true;
            if (count < n.most) {
                // Loop.matchInit always tries the first body. Loop.match also
                // bypasses the failed set while satisfying a required iteration.
                const bool cacheable = n.memoizeFailures && count >= std::max(1,n.least);
                auto* failed = cacheable ? &failedPositions[&n] : nullptr;
                if (!failed || failed->count(pos) == 0) {
                    if (run(atom,pos,[&](int end) { return end == pos ? next(pos) : step(end,count+1); }))
                        return true;
                    if (failed) failed->insert(pos);
                }
            }
            return !n.lazy && count >= n.least && next(pos);
        };
        return step(i, 0);
    }

    // Curly tests its atom with an independent accept; GroupCurly additionally
    // restores its own group when backing off while retaining nested captures.
    bool independentRepeat(const Node& n, const Node& atom, int start, const Next& next) {
        const int group = atom.kind == Node::group && !n.possessive ? atom.data : -1;
        const Range original = group < 0 ? Range{} : captures[group];
        const Node& body = group < 0 ? atom : atom.children.front();
        auto advance = [&](int pos) {
            int end = -1;
            run(body,pos,[&](int accepted) { last = end = accepted; return true; });
            return end;
        };
        auto restore = [&]() { if (group >= 0) captures[group] = original; };
        int pos = start;
        int count = 0;
        for (; count < n.least; ++count) {
            const int end = advance(pos);
            if (end < 0) { restore(); return false; }
            if (group >= 0) captures[group] = {pos,end};
            pos = end;
        }
        const Range required = group < 0 ? Range{} : captures[group];
        std::vector<int> ends{pos};
        while (count < n.most) {
            if (n.lazy && next(pos)) return true;
            const int end = advance(pos);
            if (end < 0 || end == pos) break;
            if (group >= 0) captures[group] = {pos,end};
            ends.push_back(pos = end);
            ++count;
        }
        if (n.possessive || n.lazy) {
            if ((!n.lazy || count == n.most) && next(pos)) return true;
        } else {
            for (std::size_t k = ends.size(); k-- > 0;) {
                if (group >= 0) captures[group] = k ? Range{ends[k-1],ends[k]} : required;
                if (next(ends[k])) return true;
            }
        }
        restore();
        return false;
    }
};
} // namespace

std::optional<CapturingLookbehind> CapturingLookbehind::parse(const std::string& source) {
    const bool observesBoundary = source.find(R"(\b)") != std::string::npos || source.find(R"(\B)") != std::string::npos ||
                                  source.find(R"(\X)") != std::string::npos;
    if (!observesBoundary && source.find("(?<=") == std::string::npos && source.find("(?<!") == std::string::npos)
        return {};
    try {
        Parser parser(source);
        CapturingLookbehind result;
        auto root = parser.parse();
        if (!containsBackreference(root)) markMemoizedLoops(root);
        result.root_ = std::make_shared<Node>(std::move(root));
        result.names_ = std::move(parser.names);
        result.captures_ = parser.captures;
        result.valid_ = parser.valid;
        result.supplementary_ = parser.supplementary;
        if (observesBoundary) {
            int width = 0;
            studyMinimum(*result.root_,width);
            result.minimumSearch_ = std::max(0,width);
        }
        return result;
    } catch (const Unhandled&) {
        return {};
    }
}

std::optional<CapturingLookbehind::Match> CapturingLookbehind::find(const icu::UnicodeString& value, int from, int lastMatch) const {
    Evaluation evaluator{value, std::vector<Range>(captures_ + 1), supplementary_, lastMatch, lastMatch};
    try {
        for (int i = from; i <= value.length()-minimumSearch_;) {
            int end = i;
            if (evaluator.run(*root_, i, [&](int pos) {
                    end = pos;
                    return true;
                })) {
                evaluator.captures[0] = {i, end};
                Match match{i, end, {}};
                for (auto range : evaluator.captures)
                    match.groups.push_back(range.start < 0 ? icu::UnicodeString{}
                                                           : value.tempSubStringBetween(range.start, range.end));
                return match;
            }
            if (i == value.length())
                break;
            i += supplementary_ ? U16_LENGTH(evaluator.codePoint(i)) : 1;
        }
    } catch (const Bounds&) {
        // RegEx.transform stops its substitution chain on the JDK exception.
        return Match{-1, -1, {}};
    }
    return {};
}

int CapturingLookbehind::groupNumber(const std::string& name) const {
    auto it = names_.find(name);
    return it == names_.end() ? -1 : it->second;
}
bool CapturingLookbehind::valid() const { return valid_; }
} // namespace ranger::java_text
