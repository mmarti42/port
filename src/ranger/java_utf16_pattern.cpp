#include "ranger/java_utf16_pattern.hpp"
#include "ranger/java_canonical.hpp"
#include "ranger/java_grapheme.hpp"
#include "ranger/java_text.hpp"

#include <unicode/utf16.h>
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string_view>

namespace ranger {
namespace {

using Mode = JavaUtf16Pattern::Mode;

int codePointAt(const icu::UnicodeString& value, int i) {
    const auto unit = value[i];
    return U16_IS_LEAD(unit) && i+1 < value.length() && U16_IS_TRAIL(value[i+1])
        ? U16_GET_SUPPLEMENTARY(unit, value[i+1]) : unit;
}

struct Flags {
    bool insensitive = false, unicodeCase = false, unicodeClass = false, canonical = false, multiline = false, dotAll = false;
    Mode mode() const { return insensitive ? (unicodeCase ? Mode::unicode : Mode::ascii) : Mode::exact; }
    bool apply(std::string_view flags) {
        bool on = true;
        for (char c : flags) {
            switch (c) {
                case '-': on = false; break;
                case 'i': insensitive = on; break;
                case 'u': unicodeCase = on; break;
                case 'U': unicodeClass = unicodeCase = on; break;
                case 'c': canonical = on; break;
                case 'm': multiline = on; break;
                case 's': dotAll = on; break;
                default: return false;
            }
        }
        return !flags.empty();
    }
    std::string prefix() const {
        std::string flags;
        if (insensitive) flags += 'i';
        if (unicodeClass) flags += 'U';
        if (unicodeCase) flags += 'u';
        if (dotAll) flags += 's';
        return flags.empty() ? "" : "(?" + flags + ")";
    }
};

bool asciiLetter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

struct Unsupported {};

} // namespace


// Keep Java's control flow around references. ICU supplies the translated
// one-code-point predicates; it cannot supply the actual CIBackRef operation.
class JavaUtf16PatternParser {
    using Op = JavaUtf16Pattern::Op;
    using Code = std::vector<JavaUtf16Pattern::Instruction>;
    struct Fragment { Code code; bool consumes = false; int literal = -1; };

public:
    JavaUtf16PatternParser(const std::string& expression, bool (*single)(int)) : source(expression), unicodeSingle(single) {}

    std::optional<JavaUtf16Pattern> parse() {
        if (source.empty() || source.size() > 4096) return {};
        Flags flags;
        if (at("(?")) {
            const auto flagsEnd = source.find_first_of(":)", pos+2);
            if (flagsEnd != source.npos && source[flagsEnd] == ')' &&
                    flags.apply(std::string_view(source).substr(2, flagsEnd-2))) {
                pos = flagsEnd+1;
            }
        }
        Fragment body = expression(flags,0);
        if (pos != source.size() || !(requiresProgram || (hasSensitiveLeaf && (hasAssertion || !body.consumes)))) return {};
        plan.program = std::move(body.code);
        return std::move(plan);
    }

private:
    const std::string& source;
    bool (*unicodeSingle)(int);
    size_t pos = 0;
    JavaUtf16Pattern plan;
    bool requiresProgram = false, hasAssertion = false, hasSensitiveLeaf = false;

    bool at(std::string_view token) const { return source.compare(pos,token.size(),token) == 0; }
    bool take(char c) {
        if (pos >= source.size() || source[pos] != c) return false;
        ++pos;
        return true;
    }
    static void append(Code& to, const Code& from) {
        if (to.size()+from.size() > 2048) throw Unsupported{};
        to.insert(to.end(),from.begin(),from.end());
    }
    int number() {
        int n;
        auto [end,ec] = std::from_chars(source.data()+pos,source.data()+source.size(),n);
        if (ec != std::errc{} || n < 0) throw Unsupported{};
        pos = static_cast<size_t>(end-source.data());
        return n;
    }
    std::string groupName() {
        size_t start = pos;
        if (pos == source.size() || !asciiLetter(source[pos])) throw Unsupported{};
        while (pos < source.size() && (asciiLetter(source[pos]) || (source[pos] >= '0' && source[pos] <= '9'))) ++pos;
        std::string name = source.substr(start,pos-start);
        if (!take('>')) throw Unsupported{};
        return name;
    }
    struct Member { int literal = -1; bool property = false; };
    Member member(Flags flags, bool inClass) {
        int cp = -1;
        if (!take('\\')) {
            cp = java_text::nextUtf8(source, pos);
            if (cp < 0) throw Unsupported{};
            if (cp > 0xffff) { plan.skipPairs = true; hasSensitiveLeaf = true; }
            return {cp,false};
        }
        if (pos == source.size()) throw Unsupported{};
        char code = source[pos++];
        if (code == 'p' || code == 'P') {
            std::string name;
            if (take('{')) {
                auto close = source.find('}',pos);
                if (close == source.npos) throw Unsupported{};
                name = source.substr(pos,close-pos);
                pos = close+1;
            } else if (pos < source.size()) name = source[pos++];
            else throw Unsupported{};
            const std::string bmp = "|L1|ASCII|Alnum|Alpha|Blank|Cntrl|Digit|Graph|Lower|Print|Punct|Space|Upper|XDigit|";
            if (code == 'P' || (!flags.canonical && (flags.unicodeClass || bmp.find("|"+name+"|") == bmp.npos)))
                plan.skipPairs = true;
            return {-1,true};
        }
        if (std::string("wWsSdDhHvV").find(code) != std::string::npos) {
            if ((!inClass || !flags.canonical) &&
                ((code >= 'A' && code <= 'Z') || (flags.unicodeClass && (code=='w'||code=='s'||code=='d'))))
                plan.skipPairs = true;
            return {};
        }
        if (code == 'u' || code == 'x') {
            const bool braces = code == 'x' && take('{');
            const auto until = braces ? source.find('}',pos) : pos+(code == 'u' ? 4 : 2);
            if (until == source.npos || until > source.size()) throw Unsupported{};
            auto [end,error] = std::from_chars(source.data()+pos,source.data()+until,cp,16);
            if (error != std::errc{} || end != source.data()+until || cp < 0 || cp > 0x10ffff) throw Unsupported{};
            pos = until+(braces ? 1 : 0);
            if (code=='u' && U16_IS_LEAD(cp) && at(R"(\u)") && pos+6<=source.size()) {
                int low=0;
                auto [end2,e2]=std::from_chars(source.data()+pos+2,source.data()+pos+6,low,16);
                if (e2==std::errc{} && end2==source.data()+pos+6 && U16_IS_TRAIL(low)) { cp=U16_GET_SUPPLEMENTARY(cp,low); pos+=6; }
            }
        } else if (std::string("tnfrea\\.-[](){}|+*?^$").find(code) == std::string::npos) throw Unsupported{};
        if (cp >= 0xd800 && (cp <= 0xdfff || cp > 0xffff)) {
            hasSensitiveLeaf=true;
            if (inClass && !flags.canonical) plan.skipPairs=true;
        }
        return {cp,false};
    }
    void charClass(Flags flags,int depth) {
        if (depth>48 || !take('[')) throw Unsupported{};
        if (take('^') && !flags.canonical) plan.skipPairs=true;
        if (at("]")) throw Unsupported{};
        while (pos < source.size() && !at("]")) {
            if (at("[")) { charClass(flags,depth+1); continue; }
            if (at("&&")) { pos+=2; continue; }
            int cp=member(flags,true).literal;
            if (cp < 0) continue;
            if (at("-") && pos+1 < source.size() && source[pos+1] != ']' && source[pos+1]!='[') {
                ++pos;
                int end=member(flags,true).literal;
                if (end < cp) throw Unsupported{};
                if (!flags.canonical && (flags.insensitive || end > 0xffff || (end >= 0xd800 && cp <= 0xdfff))) plan.skipPairs=true;
            } else {
                const bool special = cp >= 256 || cp == 0xff || cp == 0xb5 || cp == 0xc5 || cp == 0xe5 ||
                                     cp == 'I' || cp == 'i' || cp == 'S' || cp == 's' || cp == 'K' || cp == 'k';
                if (!flags.canonical && special && flags.mode()==Mode::unicode && unicodeSingle(cp)) plan.skipPairs=true;
            }
        }
        if (!take(']')) throw Unsupported{};
    }
    Fragment predicate(const std::string& pattern, bool canonical, int literal = -1) {
        auto found = std::find(plan.atomPatterns.begin(),plan.atomPatterns.end(),pattern);
        int index = static_cast<int>(found-plan.atomPatterns.begin());
        if (found == plan.atomPatterns.end()) plan.atomPatterns.push_back(pattern);
        requiresProgram |= canonical;
        return {{{canonical ? Op::canonical : Op::atom,index}},true,literal};
    }
    Fragment expression(Flags flags, int depth) {
        if (depth > 48) throw Unsupported{};
        Fragment left = sequence(flags,depth);
        while (take('|')) {
            Fragment right = sequence(flags,depth);
            left.code.insert(left.code.begin(),{Op::alternative,static_cast<int>(left.code.size())+2});
            left.code.push_back({Op::jump,static_cast<int>(right.code.size())+1});
            append(left.code,right.code);
            left.consumes = left.consumes && right.consumes;
        }
        return left;
    }
    Fragment sequence(Flags& flags, int depth) {
        Fragment sequence;
        int runLength = 0, lastLiteral = -1;
        auto generalSingle = [&](int cp) {
            return cp >= 0 && ((cp >= 0xd800 && cp <= 0xdfff) || cp > 0xffff ||
                               (flags.mode() == Mode::unicode && unicodeSingle(cp)));
        };
        auto finishSlice = [&] {
            if (runLength == 1 && generalSingle(lastLiteral)) plan.skipPairs = true;
            runLength = 0;
        };
        while (pos < source.size() && !at(")") && !at("|")) {
            if (at("(?")) {
                size_t stop = pos+2;
                while (stop < source.size() && (asciiLetter(source[stop]) || source[stop]=='-')) ++stop;
                if (stop > pos+2 && stop < source.size() && source[stop]==')') {
                    finishSlice();
                    if (!flags.apply(std::string_view(source).substr(pos+2,stop-pos-2))) throw Unsupported{};
                    pos = stop+1;
                    continue;
                }
            }
            Fragment next = atom(flags,depth);
            if (next.literal >= 0 && !at("?") && !at("{") && !at("+") && !at("*")) { ++runLength; lastLiteral = next.literal; }
            else {
                finishSlice();
                if (generalSingle(next.literal)) plan.skipPairs = true;
            }
            Fragment part = quantify(std::move(next));
            sequence.consumes = sequence.consumes || part.consumes;
            append(sequence.code,part.code);
        }
        finishSlice();
        return sequence;
    }
    Fragment quantify(Fragment part) {
        if (at("++")) {
            if (!part.consumes) throw Unsupported{};
            pos += 2;
            // Each completed iteration commits its captures and discards its
            // own alternatives. The last failing iteration restores its entry state.
            Code repeat{{Op::startAtomic}};
            append(repeat,part.code);
            repeat.push_back({Op::finishAtomic});
            const int loop = static_cast<int>(repeat.size());
            repeat.push_back({Op::startAtomic});
            repeat.push_back({Op::alternative,static_cast<int>(part.code.size())+3});
            append(repeat,part.code);
            repeat.push_back({Op::finishAtomic});
            repeat.push_back({Op::jump,loop-static_cast<int>(repeat.size())});
            repeat.push_back({Op::finishAtomic});
            return {std::move(repeat),true};
        }
        int minimum, maximum;
        if (take('?')) { minimum = 0; maximum = 1; }
        else if (at("+") || at("*")) {
            minimum = take('+') ? 1 : 0;
            if (!minimum) ++pos;
            if (!part.consumes) throw Unsupported{}; // avoid a zero-width loop
            bool lazy = take('?');
            Code repeat;
            if (minimum) append(repeat,part.code);
            int loop = static_cast<int>(repeat.size());
            repeat.push_back({lazy ? Op::lazyAlternative : Op::alternative,static_cast<int>(part.code.size())+2});
            append(repeat,part.code);
            repeat.push_back({Op::jump,loop-static_cast<int>(repeat.size())});
            return {std::move(repeat),minimum > 0};
        }
        else if (take('{')) {
            minimum = number();
            maximum = take(',') ? number() : minimum;
            if (!take('}') || minimum > maximum || maximum > 64) throw Unsupported{};
        } else return part;
        // The rejected reluctant/possessive forms return to the existing mapper.
        bool lazy = take('?');
        if (at("+")) throw Unsupported{};
        Code result;
        for (int i = 0; i < maximum; ++i) {
            if (i >= minimum)
                result.push_back({lazy ? Op::lazyAlternative : Op::alternative,(maximum-i)*(static_cast<int>(part.code.size())+1)});
            append(result,part.code);
        }
        return {std::move(result),minimum > 0 && part.consumes};
    }
    Fragment atom(Flags flags, int depth) {
        const Mode mode = flags.mode();
        if (take('^')) return {{{flags.multiline ? Op::lineStart : Op::startAnchor}},false};
        if (take('$')) return {{{flags.multiline ? Op::lineEnd : Op::endAnchor}},false};
        if (take('(')) {
            int capture = 0;
            bool assertion = false, negative = false;
            if (take('?')) {
                if (take('<')) {
                    std::string name = groupName();
                    capture = ++plan.captures;
                    if (!plan.names.emplace(name,capture).second) throw Unsupported{};
                } else if (take('=')) assertion = true;
                else if (take('!')) { assertion = true; negative = true; }
                else if (!take(':')) {
                    size_t start = pos;
                    while (pos < source.size() && (asciiLetter(source[pos]) || source[pos]=='-')) ++pos;
                    if (!flags.apply(std::string_view(source).substr(start,pos-start)) || !take(':')) throw Unsupported{};
                }
            } else capture = ++plan.captures;
            if (plan.captures > 64) throw Unsupported{};
            Fragment inner = expression(flags,depth+1);
            if (!take(')')) throw Unsupported{};
            if (negative) {
                inner.code.insert(inner.code.begin(),{Op::alternative,static_cast<int>(inner.code.size())+3});
                inner.code.insert(inner.code.begin(),{Op::startAtomic});
                inner.code.push_back({Op::finishAtomic});
                inner.code.push_back({Op::fail});
                inner.code.push_back({Op::finishAtomic});
            } else if (capture || assertion) {
                inner.code.insert(inner.code.begin(),{assertion ? Op::startAssertion : Op::captureStart,capture});
                inner.code.push_back({assertion ? Op::finishAssertion : Op::captureEnd,capture});
            }
            if (assertion) { inner.consumes = false; hasAssertion = true; }
            return inner;
        }
        const size_t start = pos;
        if (at(R"(\G)")) { pos+=2; requiresProgram=true; return {{{Op::previousEnd}},false}; }
        if (at(R"(\A)")) { pos+=2; requiresProgram=true; return {{{Op::startAnchor}},false}; }
        if (at(R"(\z)")) { pos+=2; return {{{Op::absoluteEnd}},false}; }
        if (at(R"(\Z)")) { pos+=2; return {{{Op::endAnchor}},false}; }
        if (at(R"(\X)")) { pos+=2; return {{{Op::grapheme}},true}; }
        if (at("\\") && pos+1<source.size() && (source[pos+1]=='k' || (source[pos+1]>='1' && source[pos+1]<='9'))) {
            ++pos;
            int capture = 0;
            if (at("k<")) {
                pos += 2;
                const auto named = plan.names.find(groupName());
                if (named == plan.names.end()) throw Unsupported{};
                capture = named->second;
            } else {
                if (pos == source.size() || source[pos] < '1' || source[pos] > '9') throw Unsupported{};
                capture = number();
                if (capture > plan.captures) throw Unsupported{};
            }
            requiresProgram = true;
            return {{{Op::reference,capture,mode}},false};
        }
        int literal = -1;
        bool canonical = false;
        if (at("[")) {
            hasSensitiveLeaf = true;
            charClass(flags,0);
            canonical = flags.canonical;
        } else if (at(R"(\Q)")) {
            pos+=2;
            auto stop=source.find(R"(\E)",pos);
            if (stop==source.npos || stop==pos) throw Unsupported{};
            Fragment run;
            int first=-1,count=0;
            while (pos<stop) {
                size_t at=pos;
                int cp=member(flags,false).literal;
                if (cp<0 || (cp<128 && !asciiLetter(static_cast<char>(cp)))) throw Unsupported{};
                if (++count==1) first=cp;
                else if (cp>=128 || first>=128) throw Unsupported{};
                append(run.code,predicate(flags.prefix()+source.substr(at,pos-at),false).code);
            }
            pos=stop+2;
            if (count>1 && (at("?")||at("*")||at("+")||at("{"))) throw Unsupported{};
            run.literal=count==1 ? first : -1;
            run.consumes=true;
            return run;
        } else if (at("\\")) {
            auto token=member(flags,false);
            canonical=flags.canonical && token.property;
            literal=token.literal;
            if (literal>=0 && flags.insensitive) throw Unsupported{};
        } else {
            int cp=member(flags,false).literal;
            if (cp < 0 || (cp < 128 && cp != '.' && !asciiLetter(static_cast<char>(cp)) && !(cp >= '0' && cp <= '9')))
                throw Unsupported{};
            if (cp != '.') literal = cp;
            if (cp >= 128 && mode == Mode::unicode &&
                ((start && (static_cast<unsigned char>(source[start-1]) >= 128 || asciiLetter(source[start-1]))) ||
                 (pos < source.size() && (static_cast<unsigned char>(source[pos]) >= 128 || asciiLetter(source[pos])))))
                throw Unsupported{};
        }
        return predicate(flags.prefix()+source.substr(start,pos-start),canonical,literal);
    }
};

std::optional<JavaUtf16Pattern> JavaUtf16Pattern::parse(const std::string& source, bool (*unicodeSingle)(int)) {
    try { return JavaUtf16PatternParser(source,unicodeSingle).parse(); }
    catch (const Unsupported&) { return {}; }
}

JavaUtf16Pattern::Status JavaUtf16Pattern::find(const icu::UnicodeString& value, Matchers& atoms, int from, int previousEnd, Match& match) const {
    struct Span { int start = -1, end = -1; uint64_t write = 0; };
    struct Cut { size_t alternatives; int position; uint64_t before; };
    struct State {
        int pc, position;
        std::vector<Span> spans;
        std::vector<int> starts;
        std::vector<Cut> cuts;
        uint64_t checkpoint = 0;
    };
    const int n = value.length();
    UErrorCode status = U_ZERO_ERROR;
    std::vector<Span> committed(captures+1);
    uint64_t revision = 0;
    // Branches containing references cannot be merged solely by position:
    // distinct captures can change all following comparisons. Bound this search
    // in the caller's process and report exhaustion before producing a name.
    const uint64_t workLimit = std::max<uint64_t>(1'000'000,64*(uint64_t(n)+1)*(program.size()+1));
    uint64_t steps = 0;
    for (int start = from; start <= n;) {
        State state{0,start,committed,std::vector<int>(captures+1,-1),{}};
        std::vector<State> alternatives;
        for (;;) {
            if (++steps > workLimit)
                throw std::invalid_argument("unsupported Java name-mapping pattern: backreference search limit");
            if (state.pc == static_cast<int>(program.size())) {
                match = {start,state.position,std::vector<icu::UnicodeString>(captures+1)};
                state.spans[0] = {start,state.position};
                for (int i = 0; i <= captures; ++i) {
                    const auto span = state.spans[i];
                    if (span.start >= 0 && span.end >= span.start)
                        match.groups[i] = value.tempSubStringBetween(span.start,span.end);
                }
                return Status::found;
            }
            const auto instruction = program[state.pc++];
            const int arg = instruction.arg, pos = state.position;
            bool ok = true;
            switch (instruction.op) {
            case Op::fail: ok=false; break;
            case Op::absoluteEnd: ok=pos==n; break;
            case Op::previousEnd: ok=pos==previousEnd; break;
            case Op::lineStart:
                ok=pos<n && (pos==0 || value[pos-1]=='\n' || (value[pos-1]=='\r' && value[pos]!='\n') ||
                            value[pos-1]==0x85 || value[pos-1]==0x2028 || value[pos-1]==0x2029);
                break;
            case Op::lineEnd:
                ok=pos==n || value[pos]=='\r' || (value[pos]=='\n' && (!pos || value[pos-1]!='\r')) ||
                   value[pos]==0x85 || value[pos]==0x2028 || value[pos]==0x2029;
                break;
            case Op::startAnchor: ok = pos == 0; break;
            case Op::endAnchor:
                // Dollar also precedes a final Java line terminator. CR-LF
                // forms one terminator and cannot be entered at its LF.
                ok = pos == n ||
                     (pos == n-2 && value[pos] == '\r' && value[pos+1] == '\n') ||
                     (pos == n-1 && ((value[pos] == '\n' && (!pos || value[pos-1] != '\r')) ||
                                      value[pos] == '\r' || value[pos] == 0x85 || value[pos] == 0x2028 || value[pos] == 0x2029));
                break;
            case Op::atom:
                if (pos == n) { ok = false; break; }
                state.position += U16_LENGTH(codePointAt(value,pos));
                atoms[arg]->region(pos,state.position,status);
                ok = atoms[arg]->matches(status);
                if (U_FAILURE(status)) throw std::runtime_error(u_errorName(status));
                break;
            case Op::canonical: {
                if (pos == n) { ok=false; break; }
                auto choices=canonicalLeafChoices(value,pos,atoms[arg]->pattern());
                if (!choices.count) { ok=false; break; }
                for (int i=0;i<choices.count-1;++i) {
                    alternatives.push_back(state);
                    alternatives.back().position=choices.ends[i];
                    alternatives.back().checkpoint=revision;
                }
                state.position=choices.ends[choices.count-1];
                break;
            }
            case Op::grapheme:
                if (pos==n) ok=false;
                else state.position=javaGraphemeAt(value,pos);
                break;
            case Op::captureStart: state.starts[arg] = pos; break;
            case Op::captureEnd: state.spans[arg] = {state.starts[arg],pos,++revision}; break;
            case Op::jump: state.pc += arg-1; break;
            case Op::alternative:
            case Op::lazyAlternative:
                alternatives.push_back(state);
                if (instruction.op == Op::alternative) alternatives.back().pc += arg-1;
                else state.pc += arg-1;
                alternatives.back().checkpoint = revision;
                break;
            case Op::startAtomic:
            case Op::startAssertion:
                state.cuts.push_back({alternatives.size(),pos,revision});
                break;
            case Op::finishAssertion:
            case Op::finishAtomic: {
                const auto cut = state.cuts.back();
                state.cuts.pop_back();
                alternatives.resize(cut.alternatives);
                // Captures set by an accepted assertion or possessive iteration
                // survive backtracking to an earlier alternative (JDK GroupTail).
                for (int group = 1; group <= captures; ++group) {
                    if (state.spans[group].write > cut.before) {
                        committed[group] = state.spans[group];
                        committed[group].write = ++revision;
                    }
                }
                if (instruction.op == Op::finishAssertion) state.position = cut.position;
                break;
            }
            case Op::reference: {
                const auto saved = state.spans[arg];
                const int width = saved.end-saved.start;
                if (saved.end < 0 || width > n-pos) { ok = false; break; }
                const auto comparison = JavaCIReference::compare(value,saved.start,width,pos,instruction.mode);
                if (comparison < 0) return Status::bounds;
                ok = comparison > 0;
                state.position += width;
                break;
            }
            }
            if (!ok) {
                if (alternatives.empty()) break;
                state = std::move(alternatives.back());
                alternatives.pop_back();
                for (int group = 1; group <= captures; ++group)
                    if (committed[group].write > state.checkpoint) state.spans[group] = committed[group];
            }
        }
        if (start == n) break;
        start += skipPairs ? U16_LENGTH(codePointAt(value,start)) : 1;
    }
    return Status::absent;
}

} // namespace ranger
