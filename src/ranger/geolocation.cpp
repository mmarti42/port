#include "ranger/geolocation.hpp"
#include "ranger/java_text.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger {
namespace {

using nlohmann::json;
using Strings = std::vector<std::string>;
#include "ranger_geolocation.inc"

const json &field(const json &obj, const std::string &key) {
    static const json absent;
    auto it = obj.find(key);
    return it == obj.end() ? absent : *it;
}

std::string option(const json &options, const char *key, const char *fallback = "") {
    const auto &value = field(options, key);
    if (value.is_null())
        return fallback;
    if (value.is_string())
        return value.get<std::string>();
    if (value.is_boolean() || value.is_number())
        return value.dump();
    throw std::invalid_argument(std::string("invalid geolocation option ") + key);
}

std::int64_t signedAddress(std::uint32_t value) {
    return value <= INT32_MAX ? value : static_cast<std::int64_t>(value) - (std::int64_t{1} << 32);
}

std::optional<std::int64_t> ipAddress(const std::string &text) {
    if (text.empty())
        return {};
    if (text.find(':') != text.npos) {
        std::array<unsigned char, 16> bytes{};
        const auto scope = text.find('%');
        if (scope == text.size() - 1)
            return {};
        if (inet_pton(AF_INET6, text.substr(0, scope).c_str(), bytes.data()) != 1)
            return {};
        if (std::any_of(bytes.begin(), bytes.begin() + 10, [](auto b) { return b != 0; }) ||
            bytes[10] != 255 || bytes[11] != 255)
            return 0;
        std::uint32_t value = 0;
        for (std::size_t i = 12; i < 16; ++i)
            value = value * 256 + bytes[i];
        return signedAddress(value);
    }
    // InetAddress accepts compact numeric dotted forms such as 127.1.
    unsigned pieces = 0;
    std::uint32_t address = 0;
    std::size_t pos = 0;
    while (true) {
        auto dot = text.find('.', pos), end = dot == text.npos ? text.size() : dot;
        if (pos == end || ++pieces > 4)
            return {};
        std::uint32_t number = 0;
        auto [p, ec] = std::from_chars(text.data() + pos, text.data() + end, number);
        if (ec != std::errc{} || p != text.data() + end)
            return {};
        if (dot == text.npos) {
            unsigned bits = 8 * (5 - pieces);
            if (bits != 32 && number >= (std::uint32_t{1} << bits))
                return {};
            return signedAddress(bits == 32 ? number : (address << bits) | number);
        }
        if (number > 255)
            return {};
        address = address * 256 + number;
        pos = end + 1;
    }
}

std::optional<std::int64_t> endpoint(const std::string &text, bool dotted) {
    if (dotted)
        return ipAddress(text);
    if (text.empty() || text.find_first_not_of("0123456789") != text.npos)
        return {};
    std::int64_t num = 0;
    auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), num);
    if (ec != std::errc{} || p != text.data() + text.size())
        throw std::invalid_argument("out-of-range numeric geolocation IP: " + text);
    return num == 0 ? 0x7f000001 : signedAddress(static_cast<std::uint32_t>(num));
}

Strings csvFields(const std::string &line) {
    Strings fields;
    for (std::size_t pos = 0; pos < line.size();) {
        auto sep = line.find(',', pos);
        if (sep != pos)
            fields.emplace_back(line.substr(pos, sep == line.npos ? sep : sep - pos));
        if (sep == line.npos)
            break;
        pos = sep + 1;
    }
    return fields;
}

struct Row {
    std::int64_t from = 0, to = 0;
    Strings values;
};

bool rowLess(const Row &a, const Row &b) {
    if (a.from != b.from)
        return a.from < b.from;
    if (a.to != b.to)
        return a.to < b.to;
    if (a.values.size() != b.values.size())
        return a.values.size() < b.values.size();
    for (std::size_t i = 0; i < a.values.size(); ++i)
        if (a.values[i] != b.values[i])
            return javaString(a.values[i]) < javaString(b.values[i]);
    return false;
}

struct GeolocationFileStore {
    GeolocationFileStore() = default;
    Strings attributes;
    std::vector<Row> nodes;

    GeolocationFileStore(const std::string &data, bool dotted) {
        bool haveHeader = false;
        std::vector<Row> rows;
        for (std::size_t pos = 0; pos < data.size();) {
            auto end = data.find_first_of("\r\n", pos);
            const auto line = java_text::trim(data.substr(pos, end == data.npos ? end : end - pos));
            pos = end == data.npos ? data.size() : end + 1;
            if (end != data.npos && data[end] == '\r' && pos < data.size() && data[pos] == '\n')
                ++pos;
            if (!line.empty() && line.front() == '#')
                continue;
            auto fields = csvFields(line);
            if (!haveHeader) {
                if (fields.size() < 3)
                    throw std::invalid_argument("invalid geolocation metadata");
                attributes.assign(fields.begin() + 2, fields.end());
                haveHeader = true;
            } else if (fields.size() >= 3) {
                auto lo = endpoint(fields[0], dotted);
                if (!lo)
                    continue;
                auto hi = endpoint(fields[1], dotted);
                if (hi && *hi >= *lo)
                    rows.push_back({*lo, *hi, Strings(fields.begin() + 2, fields.end())});
            }
        }
        std::sort(rows.begin(), rows.end(), rowLess);
        rows.erase(std::unique(rows.begin(), rows.end(),
                               [](const auto &a, const auto &b) {
                                   return a.from == b.from && a.to == b.to && a.values == b.values;
                               }),
                   rows.end());
        nodes.resize(rows.size());
        std::size_t index = 0;
        // DSW rebalancing in Ranger produces this complete tree. Its shape
        // determines the winner for overlapping ranges.
        auto fill = [&](auto &&self, std::size_t k) -> void {
            if (k >= nodes.size())
                return;
            self(self, 2 * k + 1);
            nodes[k] = std::move(rows[index++]);
            self(self, 2 * k + 2);
        };
        fill(fill, 0);
    }

    const Row *lookup(std::int64_t ip) const {
        for (std::size_t k = 0; k < nodes.size();) {
            const auto &r = nodes[k];
            if (ip < r.from)
                k = 2 * k + 1;
            else if (ip > r.to)
                k = 2 * k + 2;
            else
                return &r;
        }
        return nullptr;
    }
};

struct Provider {
    std::shared_ptr<const GeolocationFileStore> database;
    std::string prefix;
};
} // namespace

struct RangerFileBasedGeolocationProvider::State {
    std::vector<Provider> providers;
};

RangerFileBasedGeolocationProvider::RangerFileBasedGeolocationProvider(const json &snapshot) {
    auto state = std::make_shared<State>();
    const auto &definitions = field(snapshot.at("serviceDef"), "contextEnrichers");
    const auto &materialized = field(snapshot, "geoData");
    if (!materialized.is_null() && !materialized.is_object())
        throw std::invalid_argument("geoData must map paths to CSV strings");
    std::map<std::string, std::shared_ptr<const GeolocationFileStore>> stores;
    for (const auto &def : definitions) {
        if (field(def, "enricher") !=
            "org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider")
            continue;
        const auto &opts = field(def, "enricherOptions");
        auto path = option(opts, "FilePath");
        if (javaBlank(path))
            path = "/etc/ranger/data/geo.txt";
        const bool force = java_text::lower(option(opts, "ForceRead", "true")) == "true";
        auto &store = stores[path];
        if (!store || force) {
            const auto &custom = field(materialized, path);
            std::string text;
            if (!custom.is_null())
                text = custom.get<std::string>();
            else if (path == "/etc/ranger/geo/geo.txt")
                text = stockDotted;
            else if (path == "/etc/ranger/geo/geo_long.txt")
                text = stockNumeric;
            else
                throw std::invalid_argument("missing snapshot geoData for " + path);
            try {
                store = std::make_shared<GeolocationFileStore>(
                    text, java_text::lower(option(opts, "IPInDotFormat", "true")) == "true");
            } catch (const std::invalid_argument &) {
                if (!store)
                    throw;
            }
        }
        state->providers.push_back({store, "LOCATION_" + option(opts, "geolocation.meta.prefix")});
    }
    state_ = std::move(state);
}

json RangerFileBasedGeolocationProvider::freeze() const {
    auto encoded = json::array();
    for (const auto& p : state_->providers) {
        auto nodes = json::array();
        for (const auto& row : p.database->nodes)
            nodes.push_back(json::array({row.from, row.to, row.values}));
        encoded.push_back({{"prefix", p.prefix}, {"attributes", p.database->attributes}, {"nodes", std::move(nodes)}});
    }
    return encoded;
}

RangerFileBasedGeolocationProvider RangerFileBasedGeolocationProvider::thaw(const json& raw) {
    auto state = std::make_shared<State>();
    for (const auto& item : raw) {
        auto store = std::make_shared<GeolocationFileStore>();
        item.at("attributes").get_to(store->attributes);
        for (const auto& row : item.at("nodes"))
            store->nodes.push_back({row.at(0).get<std::int64_t>(), row.at(1).get<std::int64_t>(), row.at(2).get<Strings>()});
        state->providers.push_back({std::move(store), item.at("prefix").get<std::string>()});
    }
    RangerFileBasedGeolocationProvider result;
    result.state_ = std::move(state);
    return result;
}

void RangerFileBasedGeolocationProvider::enrich(json &request) const {
    if (state_->providers.empty())
        return;
    const auto &addr = field(request, "clientIPAddress");
    if (addr.is_null())
        return;
    const auto ip = ipAddress(addr.get<std::string>());
    if (!ip)
        return;
    for (const auto &provider : state_->providers) {
        const auto &db = *provider.database;
        if (const auto *row = db.lookup(*ip)) {
            for (std::size_t i = 0; i < std::min(db.attributes.size(), row->values.size()); ++i)
                request["context"][provider.prefix + db.attributes[i]] = row->values[i];
        }
    }
}

} // namespace ranger
