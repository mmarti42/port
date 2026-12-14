#include "ranger/java_thai_words.hpp"

#include <algorithm>
#include <iterator>
#include <optional>
#include <set>

namespace ranger::java_text {
namespace {

#include "ranger_thai_dictionary.inc"

int column(int cp) {
    const auto row = std::upper_bound(std::begin(dictionaryColumns),std::end(dictionaryColumns),cp,
                                      [](int cp,const auto& r) {return cp < r.first;});
    return std::prev(row)->column;
}

int advance(int state, int col) {
    auto first = std::begin(dictionaryEdges)+dictionaryOffsets[state];
    auto last = std::begin(dictionaryEdges)+dictionaryOffsets[state+1];
    auto row = std::lower_bound(first,last,col,[](const auto& r, int col) {return r.column < col;});
    return row == last || row->column != col ? 0 : row->next;
}

int at(std::u16string_view text, size_t i) {
    if (i >= text.size()) return 0xffff;
    int cp = text[i];
    if (cp >= 0xd800 && cp <= 0xdbff && i+1 < text.size() && text[i+1] >= 0xdc00 && text[i+1] <= 0xdfff)
        cp = 0x10000 + ((cp-0xd800)<<10) + (text[i+1]-0xdc00);
    return cp;
}

int next(std::u16string_view text, size_t& pos) {
    const auto candidate = pos + (at(text,pos)>0xffff ? 2 : 1);
    if (candidate >= text.size()) return 0xffff;
    pos = candidate;
    return at(text,pos);
}

} // namespace

std::vector<size_t> thaiWordBreaks(std::u16string_view text, size_t begin, size_t end, size_t first) {
    std::vector<size_t> breaks, candidates;
    std::set<size_t> tried;
    std::optional<std::vector<size_t>> best;
    size_t pos = first, furthest = pos;
    int state = 0, cp = at(text,pos);
    for (;;) {
        if (advance(state,0) == -1) candidates.push_back(pos);
        state = advance(state,column(cp));
        if (state == -1) { breaks.push_back(pos); break; }
        if (state != 0 && pos < end) { cp = next(text,pos); continue; }
        if (pos > furthest) { furthest = pos; best = breaks; }
        while (!candidates.empty() && tried.count(candidates.back())) candidates.pop_back();
        if (!candidates.empty()) {
            pos = candidates.back();
            candidates.pop_back();
            while (!breaks.empty() && pos < breaks.back()) {
                tried.insert(breaks.back());
                breaks.pop_back();
            }
            breaks.push_back(pos);
        } else if (best) {
            breaks = *best;
            if (furthest >= end) break;
            pos = furthest+1;
        } else {
            if (pos != begin && (breaks.empty() || pos != breaks.back())) breaks.push_back(pos);
            next(text,pos);
            breaks.push_back(pos);
        }
        cp = at(text,pos);
        if (pos >= end) break;
    }
    if (!breaks.empty()) breaks.pop_back();
    breaks.push_back(end);
    return breaks;
}

} // namespace ranger::java_text
