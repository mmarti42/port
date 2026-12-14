#include "ranger/java_text.hpp"
#include "ranger/java_hash_order.hpp"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <vector>

namespace ranger {
namespace {

// HashMap traversal is observable in role tokens, zone selection and implied grants.
// In a tree bin, insertion links a node directly after its search parent and then
// moves the red-black root to the front of the chain.
struct Entry {
    std::size_t index;
    std::u16string units;
    std::int32_t hash;
    Entry* parent = nullptr;
    Entry* child[2] = {};
    bool red = false;
};

struct Bin {
    std::vector<Entry*> chain;
    Entry* root = nullptr;

    void rotate(Entry* node, int side) {
        Entry* pivot = node->child[side];
        node->child[side] = pivot->child[1 - side];
        if (node->child[side]) node->child[side]->parent = node;
        pivot->parent = node->parent;
        if (!node->parent) root = pivot;
        else node->parent->child[node->parent->child[1] == node] = pivot;
        pivot->child[1 - side] = node;
        node->parent = pivot;
    }

    void balance(Entry* node) {
        while (node->parent && node->parent->red) {
            Entry* parent = node->parent;
            Entry* grand = parent->parent;
            const int side = grand->child[1] == parent;
            Entry* uncle = grand->child[1 - side];
            if (uncle && uncle->red) {
                uncle->red = parent->red = false;
                grand->red = true;
                node = grand;
                continue;
            }
            if (parent->child[1 - side] == node) {
                rotate(parent, 1 - side);
                std::swap(node, parent);
            }
            parent->red = false;
            grand->red = true;
            rotate(grand, side);
        }
        root->red = false;
    }

    Entry* insert(Entry* node) {
        node->parent = node->child[0] = node->child[1] = nullptr;
        node->red = root != nullptr;
        if (!root) { root = node; return nullptr; }
        Entry* parent = root;
        for (;;) {
            const int side = node->hash != parent->hash ? node->hash > parent->hash
                : node->units != parent->units ? node->units > parent->units : node->index > parent->index;
            if (!parent->child[side]) {
                parent->child[side] = node;
                node->parent = parent;
                balance(node);
                return parent;
            }
            parent = parent->child[side];
        }
    }

    void rootFirst() {
        auto pos = std::find(chain.begin(), chain.end(), root);
        std::rotate(chain.begin(), pos, pos + 1);
    }

    void treeify() {
        root = nullptr;
        for (auto* node : chain) insert(node);
        rootFirst();
    }
};

void grow(std::vector<Bin>& bins) {
    const auto size = bins.size();
    std::vector<Bin> next(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        const auto& previous = bins[i];
        for (auto* node : previous.chain) {
            const auto idx = i + (static_cast<std::uint32_t>(node->hash) & size);
            next[idx].chain.push_back(node);
        }
        if (!previous.root) continue;
        for (auto idx : {i, i + size}) {
            auto& bin = next[idx];
            if (bin.chain.size() <= 6) continue;
            if (bin.chain.size() == previous.chain.size()) bin.root = previous.root;
            else bin.treeify();
        }
    }
    bins = std::move(next);
}
std::uint32_t stringHash(std::u16string_view text) {
    std::uint32_t hash = 0;
    for (auto unit : text) hash = hash * 31 + unit;
    return hash;
}

std::int32_t spread(std::uint32_t hash) { return static_cast<std::int32_t>(hash ^ (hash >> 16)); }

template<typename T, typename MakeEntry>
void order(std::vector<T>& values, std::size_t initialCapacity, MakeEntry makeEntry) {
    if (values.size() < 2) return;
    std::size_t capacity = 1;
    while (capacity < initialCapacity) capacity *= 2;
    std::vector<Bin> bins(capacity);
    std::deque<Entry> entries;
    for (std::size_t i = 0; i < values.size(); ++i) {
        entries.push_back(makeEntry(i, values[i]));
        auto* node = &entries.back();
        auto& bin = bins[static_cast<std::uint32_t>(node->hash) & (bins.size() - 1)];
        if (bin.root) {
            auto* parent = bin.insert(node);
            bin.chain.insert(std::find(bin.chain.begin(), bin.chain.end(), parent) + 1, node);
            bin.rootFirst();
        } else {
            bin.chain.push_back(node);
            if (bin.chain.size() >= 9) {
                if (bins.size() < 64) grow(bins);
                else bin.treeify();
            }
        }
        if (entries.size() > bins.size() * 3 / 4) grow(bins);
    }
    std::vector<T> result;
    result.reserve(values.size());
    for (const auto& bin : bins)
        for (auto* entry : bin.chain) result.push_back(std::move(values[entry->index]));
    values = std::move(result);
}
} // namespace

void javaHashSetOrder(std::vector<std::string>& names, std::size_t initialCapacity) {
    order(names, initialCapacity, [](std::size_t index, const std::string& name) {
        auto units = javaString(name);
        const auto hash = spread(stringHash(units));
        return Entry{index, std::move(units), hash};
    });
}

void javaAccessGroupOrder(std::vector<std::vector<std::string>>& groups) {
    order(groups, 16, [](std::size_t index, const auto& group) {
        std::uint32_t hash = 0;
        for (const auto& member : group) hash += stringHash(javaString(member));
        // TreeSet is not Comparable. HashMap breaks exact hash ties between
        // distinct instances with identityHashCode. Give each set a stable
        // identity rank in this engine; the JVM can choose a different tie order.
        return Entry{index, {}, spread(hash)};
    });
}
} // namespace ranger
