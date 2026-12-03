#include "ranger/validity_schedule.hpp"
#include "ranger/java_json.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <codecvt>
#include <limits>
#include <locale>
#include <map>
#include <regex>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <cctz/civil_time.h>
#include <cctz/time_zone.h>
#include <nlohmann/json.hpp>

namespace ranger {
namespace {

using nlohmann::json;
using Zone = cctz::time_zone;
using Civil = cctz::civil_second;
using Instant = cctz::time_point<cctz::seconds>;
using Millis = std::int64_t;
using Errors = std::vector<std::string>;

Instant instant(Millis ms) {
    // duration_cast truncates negative sub-second timestamps towards zero.
    return Instant(cctz::seconds(ms / 1000 - (ms % 1000 < 0)));
}

Millis millis(Instant t) {
    return static_cast<Millis>(static_cast<std::uint64_t>(t.time_since_epoch().count()) * 1000);
}

Instant calendarWallTime(const Zone &zone, Civil civil) {
    const auto lookup = zone.lookup(civil);
    // GregorianCalendar picks the later instant for both a spring gap and a fall overlap.
    return std::max(lookup.pre, lookup.post);
}

bool javaWhitespace(char16_t ch) {
    return (ch >= 9 && ch <= 13) || (ch >= 0x1c && ch <= 0x20) || ch == 0x1680 ||
           (ch >= 0x2000 && ch <= 0x200a && ch != 0x2007) || ch == 0x2028 || ch == 0x2029 || ch == 0x205f ||
           ch == 0x3000;
}

std::u16string utf16(const std::string &value) {
    return std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t>().from_bytes(value);
}

const json &field(const json &object, const char *key) {
    static const json absent;
    if (!object.is_object())
        throw std::invalid_argument("expected schedule object");
    const auto it = object.find(key);
    return it == object.end() ? absent : *it;
}

std::string textField(const json &object, const char *key) {
    const auto &v = field(object, key);
    return v.is_null() ? "" : v.get<std::string>();
}

std::optional<int> rawOffset(std::string_view name) {
    struct Entry { std::string_view name; int seconds; };
    static constexpr Entry zones[] = {
#include "ranger_zone_offsets.inc"
    };
    const auto it = std::lower_bound(std::begin(zones), std::end(zones), name,
                                     [](const Entry& e, std::string_view id) { return e.name < id; });
    if (it != std::end(zones) && it->name == name) return it->seconds;
    return {};
}

bool fixedJavaZone(std::string_view name) {
    return name == "HST" || name == "EST" || name == "MST";
}

int calendarOffset(const Zone& zone, Instant at) {
    const auto local = zone.lookup(at);
    // At java.util.Date's upper limit the end of the last northern summer
    // is outside the signed millisecond range. SimpleTimeZone computes that
    // transition as a wrapped long and reports standard time for this summer.
    if (local.is_dst && local.cs.year() == 292278994) {
        static const Instant limit(cctz::seconds(INT64_MAX / 1000));
        if (zone.lookup(limit).is_dst) {
            if (const auto offset = rawOffset(zone.name())) return *offset;
        }
    }
    return local.offset;
}

Zone targetZone(const std::string &name) {
    const auto chars = utf16(name);
    if (std::all_of(chars.begin(), chars.end(), javaWhitespace))
        return cctz::utc_time_zone();
    // RangerValidityScheduleValidator uses the JDK's region IDs, excluding its short aliases.
    const auto offset = rawOffset(name);
    Zone zone;
    if (!offset) throw std::invalid_argument("invalid schedule timeZone " + name);
    if (fixedJavaZone(name)) return cctz::fixed_time_zone(cctz::seconds(*offset));
    if (!cctz::load_time_zone(name, &zone)) throw std::invalid_argument("missing TZif data for " + name);
    return zone;
}

// GregorianCalendar interprets dates up to 1582-10-04 as Julian. Map their
// civil labels to the proleptic Gregorian labels used by the TZif reader.
std::optional<Civil> javaCivil(int y, int m, int d, int h, int min, int sec) {
    if (y < 1 || m < 1 || m > 12 || d < 1 || h < 0 || h > 23 || min < 0 || min > 59 || sec < 0 || sec > 59)
        return {};
    if (y == 1582 && m == 10 && d >= 5 && d <= 14) return {};
    const bool julian = y < 1582 || (y == 1582 && (m < 10 || (m == 10 && d <= 4)));
    int last = cctz::civil_day(y, m + 1, 0).day();
    if (julian && m == 2 && y % 4 == 0) last = 29;
    if (d > last) return {};
    int shift = 0;
    if (julian) {
        const int leapYear = y - (m <= 2);
        shift = leapYear / 100 - leapYear / 400 - 2;
    }
    return Civil(y, m, d + shift, h, min, sec);
}

// SimpleDateFormat parses BMP decimal digits one UTF-16 code unit at a time.
int decimalDigit(char16_t c) {
    static constexpr char16_t zeroes[] = {0x30,   0x660,  0x6f0,  0x7c0,  0x966,  0x9e6,  0xa66,  0xae6,
                                          0xb66,  0xbe6,  0xc66,  0xce6,  0xd66,  0xde6,  0xe50,  0xed0,
                                          0xf20,  0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80,
                                          0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900,
                                          0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10};
    const auto it = std::upper_bound(std::begin(zeroes), std::end(zeroes), c);
    return it != std::begin(zeroes) && c - *(it - 1) < 10 ? c - *(it - 1) : -1;
}

std::optional<Instant> parseBound(const std::string &input, const Zone &local, bool strict = true) {
    if (input.empty())
        return {};
    const auto text = utf16(input);
    constexpr int limits[] = {292278994, 12, 31, 23, 59, 59};
    constexpr char16_t separators[] = u"// ::";
    int values[6]{};
    std::size_t pos = 0;
    const auto fail = [&]() { throw std::invalid_argument("invalid schedule date: " + input); };
    for (int i = 0; i < 6; ++i) {
        if (i && (pos == text.size() || text[pos++] != separators[i - 1]))
            fail();
        while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t'))
            ++pos;
        const bool negative = pos < text.size() && text[pos] == '-';
        if (negative)
            ++pos;
        const auto start = pos;
        for (; pos < text.size(); ++pos) {
            const int digit = decimalDigit(text[pos]);
            if (digit < 0)
                break;
            // SimpleDateFormat copies the Number into a Calendar integer field.
            std::int64_t value = std::int64_t(values[i]) * 10 + digit;
            if (value > INT32_MAX) fail();
            values[i] = static_cast<int>(value);
        }
        if (pos == start || (strict && ((negative && values[i]) || values[i] > limits[i])))
            fail();
        if (negative) values[i] = -values[i];
    }
    auto civil = javaCivil(values[0], values[1], values[2], values[3], values[4], values[5]);
    if (!strict && !civil) {
        const cctz::civil_month month(values[0], values[1]);
        const Civil normalized(month.year(), month.month(), values[2], values[3], values[4], values[5]);
        if (normalized < Civil(1582,10,15)) {
            const auto leapYear = month.year() - (month.month() <= 2);
            civil = normalized + (leapYear/100 - leapYear/400 - 2) * 86400;
        } else civil = normalized;
    }
    if (!civil) fail();
    // OpenJDK starts its transition table at 1900-01-01 UTC. Before this
    // point a named zone uses its raw offset, including across Julian dates.
    if (civil->year() <= 1900) {
        static const auto cutoff = cctz::convert(Civil(1900, 1, 1), cctz::utc_time_zone());
        const auto offset = rawOffset(local.name());
        const auto first = local.lookup(cutoff);
        if (offset && *civil < first.cs) {
            const auto prior = cctz::convert(*civil, cctz::utc_time_zone()) - cctz::seconds(*offset);
            if (strict && prior >= cutoff) fail();
            return prior;
        }
    }
    auto at = calendarWallTime(local, *civil);
    if (strict && cctz::convert(at, local) != *civil) fail();
    at += cctz::seconds(local.lookup(at).offset - calendarOffset(local, at));
    if (at.time_since_epoch().count() > INT64_MAX / 1000) fail();
    return at;
}

enum Field { Minute, Hour, DayOfMonth, DayOfWeek, Month, Year };
struct Span {
    int lo, hi;
};
constexpr std::array<Span, 6> bounds{{{0, 59}, {0, 23}, {1, 31}, {1, 7}, {1, 12}, {2017, 2100}}};
constexpr const char *names[] = {"minute", "hour", "dayOfMonth", "dayOfWeek", "month", "year"};
using Ranges = std::vector<Span>;

std::vector<std::string_view> split(std::string_view s, char delimiter) {
    std::vector<std::string_view> out;
    while (!s.empty()) {
        const auto end = s.find(delimiter);
        if (end != 0)
            out.push_back(s.substr(0, end));
        if (end == s.npos)
            break;
        s.remove_prefix(end + 1);
    }
    return out;
}

Ranges parseField(Field f, const std::string &expression, Span allowed, Errors &errors) {
    auto fail = [&](const char *reason) { errors.emplace_back(std::string(names[f]) + ": " + reason); };
    if (expression.empty()) {
        if (f != DayOfWeek && f != DayOfMonth)
            fail("missing expression");
        return {};
    }
    if (expression.find_first_not_of(f == Minute ? "0123456789," : "0123456789,*-") != expression.npos) {
        fail("invalid characters");
        return {};
    }
    const auto firstError = errors.size();
    bool wildcard = false;
    auto read = [&](std::string_view part, int fallback) -> std::optional<int> {
        if (part == "*") {
            wildcard = true;
            return fallback;
        }
        int n = 0;
        auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), n);
        if (ec != std::errc{} || end != part.data() + part.size()) {
            fail("invalid number");
            return {};
        }
        return n;
    };
    Ranges singles, ranges;
    for (auto token : split(expression, ',')) {
        const auto parts = split(token, '-');
        if (token.front() == '-' || token.back() == '-' || parts.empty() || parts.size() > 2) {
            fail("invalid range");
            continue;
        }
        auto lo = read(parts[0], allowed.lo);
        if (!lo)
            continue;
        if (parts.size() == 1) {
            if (parts[0] != "*") {
                if (*lo < allowed.lo || *lo > allowed.hi)
                    fail("value outside range");
                else
                    singles.push_back({*lo, *lo});
            }
            continue;
        }
        auto hi = read(parts[1], allowed.hi);
        if (!hi)
            continue;
        if (f == Year) {
            if (*lo < allowed.lo && *hi > allowed.hi)
                fail("year range spans both bounds");
        } else {
            if (*lo < allowed.lo || *lo > allowed.hi)
                fail("lower bound outside range");
            if (*hi < allowed.lo || *hi > allowed.hi)
                fail("upper bound outside range");
        }
        if (errors.size() != firstError)
            continue;
        if (*lo >= *hi) {
            fail("reversed range");
            continue;
        }
        if (std::any_of(ranges.begin(), ranges.end(), [&](Span s) { return s.lo == *lo || s.hi == *hi; })) {
            fail("duplicate range");
            continue;
        }
        ranges.push_back({*lo, *hi});
    }
    for (std::size_t i = 0; i < ranges.size(); ++i) {
        for (std::size_t j = i + 1; j < ranges.size(); ++j) {
            if (ranges[i].hi > ranges[j].lo && ranges[j].hi > ranges[i].lo)
                fail("overlapping ranges");
        }
    }
    if (wildcard)
        return {{INT32_MIN, INT32_MAX}};
    singles.insert(singles.end(), ranges.begin(), ranges.end());
    return singles;
}

std::string expression(const json &v) {
    if (v.is_null())
        return {};
    if (isJsonInteger(v))
        return v.is_number_float() ? "0" : v.dump();
    std::string out;
    for (auto ch : utf16(v.get<std::string>())) {
        if (!javaWhitespace(ch) && ch != 0x00a0 && ch != 0x85 && ch != 0x2007 && ch != 0x202f)
            out.push_back(ch < 128 ? static_cast<char>(ch) : '?');
    }
    return out;
}

Instant addDays(Instant at, int days, const Zone &zone) {
    if (!days)
        return at;
    const auto local = zone.lookup(at);
    const auto advanced = at + cctz::seconds(static_cast<std::int64_t>(days) * 86400);
    const int diff = local.offset - zone.lookup(advanced).offset;
    if (!diff)
        return advanced;
    const auto adjusted = advanced + cctz::seconds(diff);
    return cctz::civil_day(cctz::convert(adjusted, zone)) == cctz::civil_day(local.cs) + days ? adjusted
                                                                                              : advanced;
}

int weekday(Civil civil) {
    // January 4, 1970 was a Sunday. Java Calendar numbers Sunday as one.
    auto days = cctz::civil_day(civil) - cctz::civil_day(1970, 1, 4);
    return 1 + static_cast<int>((days % 7 + 7) % 7);
}

struct Recurrence {
    std::array<Ranges, 6> fields;
    int days = 0, hours = 0, minutes = 0;

    struct Previous {
        int value;
        bool borrowed;
    };
    std::optional<Previous> previous(Field f, int value, bool borrow, int wrap) const {
        if (borrow)
            --value;
        if (fields[f].empty())
            return Previous{value < bounds[f].lo ? wrap : value, false};
        bool wrapped = false;
        for (int i = bounds[f].lo; i <= bounds[f].hi; ++i, --value) {
            if (value < bounds[f].lo) {
                value = wrap;
                wrapped = true;
            }
            for (auto s : fields[f])
                if (value >= s.lo && value <= s.hi)
                    return Previous{value, wrapped};
        }
        return {};
    }

    std::optional<Instant> fill(Instant t, const Zone &zone) const {
        Civil c = cctz::convert(t, zone);
        auto m = previous(Month, c.month(), false, 12);
        if (!m)
            return {};
        auto y = previous(Year, static_cast<int>(c.year()), m->borrowed, bounds[Year].hi);
        if (!y)
            return {};
        return calendarWallTime(zone, Civil(y->value, m->value, c.day(), c.hour(), c.minute()));
    }

    std::optional<Instant> closest(Instant t, const Zone &z) const {
        Civil current = cctz::convert(t, z);
        auto m = previous(Minute, current.minute(), false, 59);
        if (!m)
            return {};
        auto h = previous(Hour, current.hour(), m->borrowed, 23);
        if (!h)
            return {};
        std::optional<Instant> dom, dow;
        if (!fields[DayOfMonth].empty()) {
            auto base = h->borrowed && current.day() == 1 ? cctz::convert(addDays(t, -1, z), z) : current;
            for (int attempt = 0; attempt < 13; ++attempt) {
                const int prevLast = cctz::civil_day(base.year(), base.month(), 0).day();
                auto day = previous(DayOfMonth, base.day(), false, prevLast);
                if (day) {
                    dom = fill(calendarWallTime(z, Civil(base.year(), base.month() - day->borrowed,
                                                         day->value, h->value, m->value)),
                               z);
                    break;
                }
                base = cctz::convert(
                    calendarWallTime(z, Civil(base.year(), base.month() - 1, std::min(base.day(), prevLast),
                                              h->value, m->value)),
                    z);
            }
        }
        if (!fields[DayOfWeek].empty()) {
            const int w = weekday(current);
            auto day = previous(DayOfWeek, w, h->borrowed, 7);
            if (day) {
                int back = w - day->value;
                if (day->borrowed && back != static_cast<int>(h->borrowed))
                    back += 7;
                const auto today = calendarWallTime(
                    z, Civil(current.year(), current.month(), current.day(), h->value, m->value));
                dow = fill(addDays(today, -back, z), z);
            }
        }
        return dom && dow ? std::max(dom, dow) : (dom ? dom : dow);
    }

    bool applies(Millis ms, const Zone &local) const {
        // The Java minute-count expression overflows as a 32-bit signed integer.
        const std::uint32_t duration = (static_cast<std::uint32_t>(days) * 24 + hours) * 60 + minutes;
        if (!duration || duration > INT32_MAX)
            return true;
        const auto start = closest(instant(ms), local);
        if (!start)
            return false;
        const auto end = addDays(*start + cctz::seconds(std::int64_t(hours) * 3600 + std::int64_t(minutes) * 60),
                                 days, local);
        // Use seconds plus the remainder to avoid overflows for multi-million-year intervals.
        const auto now = instant(ms);
        return now >= *start && (now < end || (now == end && ms % 1000 == 0));
    }
};

struct Calendar {
    Zone local = [] {
        const auto zone = cctz::local_time_zone();
        return fixedJavaZone(zone.name()) ? targetZone(zone.name()) : zone;
    }();
    std::optional<Millis> start, end;
    std::vector<Recurrence> recurrences;
};

std::optional<Millis> adjust(std::optional<Instant> t, const Zone &local, const Zone &target) {
    if (!t || !millis(*t))
        return {};
    if (millis(*t) < 0)
        return millis(*t);
    return millis(*t + cctz::seconds(calendarOffset(local, *t) - calendarOffset(target, *t)));
}

Calendar compile(const json &raw, std::optional<Millis> reference, Errors &errors) {
    Calendar out;
    try {
        const auto &rows = field(raw, "recurrences");
        if (!rows.is_null() && !rows.is_array())
            throw std::invalid_argument("recurrences must be an array");
        const auto startText = textField(raw, "startTime"), endText = textField(raw, "endTime");
        if (startText.empty() && endText.empty() && rows.empty())
            throw std::invalid_argument("empty validity schedule");
        auto bound = [&](const std::string &text) -> std::optional<Instant> {
            try {
                return parseBound(text, out.local);
            } catch (const std::invalid_argument &ex) {
                errors.emplace_back(ex.what());
                return {};
            }
        };
        auto start = bound(startText), end = bound(endText);
        if (!errors.empty())
            return out;
        const auto min =
            start ? start : (reference ? std::optional<Instant>(instant(*reference)) : std::nullopt);
        if (end && min && *end <= *min)
            errors.emplace_back("endTime must be later than startTime");
        Zone target;
        try {
            target = targetZone(textField(raw, "timeZone"));
        } catch (const std::invalid_argument &ex) {
            errors.emplace_back(ex.what());
        }
        const auto fromYear = min ? cctz::convert(*min, out.local).year() : 1;
        const auto toYear = end ? cctz::convert(*end, out.local).year() : 292278994;
        for (const auto &row : rows) {
            const auto &schedule = field(row, "schedule");
            const auto &interval = field(row, "interval");
            if (schedule.is_null() || interval.is_null()) {
                errors.emplace_back("missing recurrence schedule or interval");
                continue;
            }
            auto number = [&](const char *key) {
                const auto &v = field(interval, key);
                if (v.is_null())
                    return 0;
                if (!isJsonInteger(v) || v < INT32_MIN || v > INT32_MAX)
                    throw std::invalid_argument("invalid recurrence interval");
                return v.get<int>();
            };
            Recurrence r;
            r.days = number("days");
            r.hours = number("hours");
            r.minutes = number("minutes");
            if (r.days < 0 || r.hours < 0 || r.hours > 23 || r.minutes < 0 || r.minutes > 59 ||
                !(r.days || r.hours || r.minutes))
                errors.emplace_back("invalid recurrence interval");
            if (expression(field(schedule, "dayOfMonth")).empty() &&
                expression(field(schedule, "dayOfWeek")).empty())
                errors.emplace_back("empty dayOfMonth and dayOfWeek");
            if (!errors.empty())
                continue;
            for (int j = 0; j < 6; ++j) {
                const auto f = static_cast<Field>(j);
                auto value = expression(field(schedule, names[j]));
                auto numErrors = errors.size();
                r.fields[j] = parseField(f, value, bounds[j], errors);
                if (f == Year && errors.size() == numErrors)
                    parseField(f, value, {static_cast<int>(fromYear), static_cast<int>(toYear)}, errors);
            }
            out.recurrences.push_back(std::move(r));
        }
        out.start = adjust(start, out.local, target);
        out.end = adjust(end, out.local, target);
    } catch (const std::exception &ex) {
        errors.emplace_back(ex.what());
    }
    return out;
}

// Unlike the admin validator, the evaluator of a policy condition receives
// the policy author's raw schedule strings. Integer.valueOf accepts BMP digits
// and a leading positive sign, but does not trim whitespace around the value.
int conditionInteger(std::string_view text) {
    const auto chars = utf16(std::string(text));
    std::size_t i = !chars.empty() && (chars[0] == u'+' || chars[0] == u'-');
    bool negative = i && chars[0] == u'-';
    std::int64_t n = 0;
    if (i == chars.size()) throw std::invalid_argument("empty recurrence integer");
    for (; i < chars.size(); ++i) {
        const auto digit = decimalDigit(chars[i]);
        if (digit < 0 || (n = n * 10 + digit) > std::int64_t(INT32_MAX) + negative)
            throw std::invalid_argument("invalid recurrence integer");
    }
    return static_cast<int>(negative ? -n : n);
}

std::vector<std::string_view> javaSplit(std::string_view s, char delimiter) {
    std::vector<std::string_view> values;
    if (s.empty()) return {s};
    for (;;) {
        auto pos = s.find(delimiter);
        values.push_back(s.substr(0, pos));
        if (pos == s.npos) break;
        s.remove_prefix(pos + 1);
    }
    while (!values.empty() && values.back().empty()) values.pop_back();
    return values;
}

std::string scalarText(const json &v) {
    if (v.is_null())
        return {};
    if (v.is_string())
        return v.get<std::string>();
    if (v.is_primitive())
        return v.dump();
    throw std::invalid_argument("expected scalar schedule field");
}

Ranges conditionRanges(const json &spec) {
    auto str = scalarText(spec);
    const auto chars = utf16(str);
    if (std::all_of(chars.begin(), chars.end(), javaWhitespace))
        return {};
    Ranges result;
    for (auto part : javaSplit(str, ',')) {
        auto bounds = javaSplit(part, '-');
        if (bounds.empty())
            throw std::invalid_argument("empty recurrence range");
        if (bounds[0] == "*" || (bounds.size() > 1 && bounds[1] == "*"))
            return {{INT32_MIN, INT32_MAX}};
        const auto lo = conditionInteger(bounds[0]);
        result.push_back({lo, bounds.size() == 1 ? lo : conditionInteger(bounds[1])});
    }
    return result;
}

Zone conditionZone(const std::string &id) {
    if (rawOffset(id))
        return targetZone(id);
    // java.util.TimeZone accepts short aliases and numeric GMT offsets here.
    // An unrecognized ID resolves to GMT.
    static const std::map<std::string, std::string> aliases = {{"ACT", "Australia/Darwin"},
                                                               {"AET", "Australia/Sydney"},
                                                               {"AGT", "America/Argentina/Buenos_Aires"},
                                                               {"ART", "Africa/Cairo"},
                                                               {"AST", "America/Anchorage"},
                                                               {"BET", "America/Sao_Paulo"},
                                                               {"BST", "Asia/Dhaka"},
                                                               {"CAT", "Africa/Harare"},
                                                               {"CNT", "America/St_Johns"},
                                                               {"CST", "America/Chicago"},
                                                               {"CTT", "Asia/Shanghai"},
                                                               {"EAT", "Africa/Addis_Ababa"},
                                                               {"ECT", "Europe/Paris"},
                                                               {"IET", "America/Indiana/Indianapolis"},
                                                               {"IST", "Asia/Kolkata"},
                                                               {"JST", "Asia/Tokyo"},
                                                               {"MIT", "Pacific/Apia"},
                                                               {"NET", "Asia/Yerevan"},
                                                               {"NST", "Pacific/Auckland"},
                                                               {"PLT", "Asia/Karachi"},
                                                               {"PNT", "America/Phoenix"},
                                                               {"PRT", "America/Puerto_Rico"},
                                                               {"PST", "America/Los_Angeles"},
                                                               {"SST", "Pacific/Guadalcanal"},
                                                               {"VST", "Asia/Ho_Chi_Minh"}};
    if (auto it = aliases.find(id); it != aliases.end())
        return targetZone(it->second);
    return cctz::utc_time_zone();
}

// TimeZone.parseCustomTimeZone counts digits on either side of the colon.
// Without a colon, more than two digits encode HHMM even with leading zeroes.
std::optional<std::int32_t> customOffsetMillis(const std::string &id) {
    if (id.size() < 5 || id.compare(0, 3, "GMT") || (id[3] != '+' && id[3] != '-'))
        return {};
    std::int32_t hours = 0;
    std::uint32_t value = 0;
    std::size_t digits = 0;
    bool colon = false;
    for (std::size_t i = 4; i < id.size(); ++i) {
        const char c = id[i];
        if (c == ':' && !colon && digits <= 2) {
            hours = static_cast<std::int32_t>(value);
            value = 0;
            digits = 0;
            colon = true;
        } else if (c >= '0' && c <= '9') {
            value = value * 10u + static_cast<unsigned>(c - '0');
            ++digits;
        } else
            return {};
    }
    auto minutes = static_cast<std::int32_t>(value);
    if (colon) {
        if (digits != 2)
            return {};
    } else if (digits <= 2) {
        hours = minutes;
        minutes = 0;
    } else {
        hours = minutes / 100;
        minutes %= 100;
    }
    if (hours > 23 || minutes > 59)
        return {};
    const auto offset = (static_cast<std::uint32_t>(hours) * 60u + static_cast<std::uint32_t>(minutes)) * 60000u;
    return static_cast<std::int32_t>(id[3] == '-' ? 0u - offset : offset);
}

// OpenJDK's SystemV aliases retain pre-1987 US rules, including the two
// emergency-season exceptions. Ranger only adjusts bounds after the Unix epoch.
std::optional<int> systemVOffset(const std::string &id, Instant at) {
    static const std::map<std::string, int> offsets = {
        {"SystemV/AST4", -4},    {"SystemV/AST4ADT", -4}, {"SystemV/CST6", -6},    {"SystemV/CST6CDT", -6},
        {"SystemV/EST5", -5},    {"SystemV/EST5EDT", -5}, {"SystemV/HST10", -10},  {"SystemV/MST7", -7},
        {"SystemV/MST7MDT", -7}, {"SystemV/PST8", -8},    {"SystemV/PST8PDT", -8}, {"SystemV/YST9", -9},
        {"SystemV/YST9YDT", -9}};
    const auto found = offsets.find(id);
    if (found == offsets.end())
        return {};
    const int standard = found->second * 3600;
    if (id.back() != 'T')
        return standard;
    const auto fixed = cctz::fixed_time_zone(cctz::seconds(standard));
    const auto year = cctz::convert(at, fixed).year();
    if (year == 292278994)
        return standard;
    auto sunday = [&](int month, int start) {
        const Civil first(year, month, start, 2);
        return Civil(year, month, start + (8 - weekday(first)) % 7, 2);
    };
    auto begin = year == 1974 ? Civil(year, 1, 6, 2) : year == 1975 ? Civil(year, 2, 23, 2) : sunday(4, 24);
    auto end = year == 1974 ? Civil(year, 11, 24, 2) : sunday(10, 25);
    return at >= cctz::convert(begin, fixed) && at < cctz::convert(end, fixed) - cctz::seconds(3600) ? standard + 3600
                                                                                                     : standard;
}

Calendar compileCondition(const json &raw) {
    Calendar out;
    const auto id = scalarText(field(raw, "timeZone"));
    const auto target = conditionZone(id);
    const auto custom = customOffsetMillis(id);
    const auto bound = [&](const char *key) -> std::optional<Millis> {
        const auto text = scalarText(field(raw, key));
        try {
            auto t = parseBound(text, out.local, false);
            if (t && millis(*t) > 0 && custom) {
                const auto shifted = static_cast<std::uint64_t>(millis(*t)) +
                                     static_cast<std::uint64_t>(calendarOffset(out.local, *t) * 1000LL - *custom);
                return static_cast<Millis>(shifted);
            }
            if (t && millis(*t) > 0 && id.compare(0, 8, "SystemV/") == 0)
                if (auto offset = systemVOffset(id, *t))
                    return millis(*t + cctz::seconds(calendarOffset(out.local, *t) - *offset));
            return adjust(t, out.local, target);
        } catch (const std::invalid_argument &) {
            return {}; // SimpleDateFormat parse failure leaves just this bound unset.
        }
    };
    out.start = bound("startTime");
    out.end = bound("endTime");
    const auto &rows = field(raw, "recurrences");
    if (!rows.is_null() && !rows.is_array())
        throw std::invalid_argument("recurrences must be an array");
    for (const auto &row : rows) {
        Recurrence recurrence;
        if (!row.is_null()) {
            const auto &interval = field(row, "interval");
            if (!interval.is_null()) {
                const auto number = [&](const char *key) {
                    const auto &value = field(interval, key);
                    return value.is_null() ? 0 : conditionInteger(scalarText(value));
                };
                recurrence.days = number("days");
                recurrence.hours = number("hours");
                recurrence.minutes = number("minutes");
            }
            const std::uint32_t duration =
                (static_cast<std::uint32_t>(recurrence.days) * 24 + recurrence.hours) * 60 + recurrence.minutes;
            if (duration && duration <= INT32_MAX) {
                const auto &spec = field(row, "schedule");
                for (std::size_t i = 0; i < recurrence.fields.size(); ++i)
                    recurrence.fields[i] = conditionRanges(field(spec, names[i]));
            }
        }
        out.recurrences.push_back(std::move(recurrence));
    }
    return out;
}

} // namespace

struct RangerValidityScheduleEvaluator::State {
    Calendar calendar;
};

std::int64_t requestTimeMillis(const json &request) {
    const auto &time = field(request, "accessTime");
    if (time.is_null())
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    if (isJsonInteger(time)) {
        if (time.is_number_unsigned() && time.get<std::uint64_t>() > INT64_MAX)
            throw std::invalid_argument("accessTime out of range");
        return time.get<std::int64_t>();
    }
    const auto input = time.get<std::string>();
    static const std::regex fixture(
        R"(^([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3})([+-])([0-9]{2})([0-9]{2})$)");
    static const std::regex iso(
        R"(^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$)");
    std::smatch m;
    const bool javaFormat = std::regex_match(input, m, fixture);
    if (!javaFormat && !std::regex_match(input, m, iso))
        throw std::invalid_argument("invalid Ranger timestamp: " + input);
    std::array<int, 6> v{};
    for (std::size_t i = 0; i < v.size(); ++i)
        v[i] = std::stoi(m[i + 1]);
    Civil c(v[0], v[1], v[2], v[3], v[4], v[5]);
    if (javaFormat) {
        const auto legacy = javaCivil(v[0], v[1], v[2], v[3], v[4], v[5]);
        if (!legacy) throw std::invalid_argument("invalid Ranger calendar date: " + input);
        c = *legacy;
    } else if (c.year() != v[0] || c.month() != v[1] || c.day() != v[2] || c.hour() != v[3] ||
               c.minute() != v[4] || c.second() != v[5])
        throw std::invalid_argument("invalid calendar date: " + input);
    Millis out = millis(cctz::convert(c, cctz::utc_time_zone()));
    if (m[7].matched)
        out += std::stoi((m[7].str() + "00").substr(0, 3));
    if (m[8].matched) {
        int h = std::stoi(m[9]), minute = std::stoi(m[10]);
        if (h > 23 || minute > 59)
            throw std::invalid_argument("invalid UTC offset: " + input);
        out += (m[8] == "+" ? -1 : 1) * (h * 60 + minute) * 60000;
    }
    return out;
}

std::vector<std::string> RangerValidityScheduleValidator::validate(const json &raw,
                                                                   std::optional<std::int64_t> reference) {
    Errors errors;
    compile(raw, reference, errors);
    return errors;
}

RangerValidityScheduleEvaluator::RangerValidityScheduleEvaluator(const json &raw) {
    Errors errors;
    auto calendar = compile(raw, {}, errors);
    if (!errors.empty())
        throw std::invalid_argument(errors.front());
    state_ = std::make_shared<State>(State{std::move(calendar)});
}

RangerValidityScheduleEvaluator RangerValidityScheduleEvaluator::fromCondition(const json& raw) {
    return RangerValidityScheduleEvaluator(std::make_shared<State>(State{compileCondition(raw)}));
}

json RangerValidityScheduleEvaluator::freeze() const {
    const auto &cal = state_->calendar;
    json rows = json::array();
    for (const auto &recurrence : cal.recurrences) {
        json fields = json::array();
        for (const auto &ranges : recurrence.fields) {
            json field = json::array();
            for (const auto &span : ranges) field.push_back({span.lo, span.hi});
            fields.push_back(std::move(field));
        }
        rows.push_back({{"fields", std::move(fields)}, {"days", recurrence.days},
                        {"hours", recurrence.hours}, {"minutes", recurrence.minutes}});
    }
    return {{"zone", cal.local.name()}, {"start", cal.start ? json(*cal.start) : json(nullptr)},
            {"end", cal.end ? json(*cal.end) : json(nullptr)}, {"rows", std::move(rows)}};
}

RangerValidityScheduleEvaluator RangerValidityScheduleEvaluator::thaw(const json &image) {
    Calendar cal;
    if (!cctz::load_time_zone(image.at("zone").get<std::string>(), &cal.local))
        throw std::invalid_argument("compiled calendar time zone unavailable");
    if (!image.at("start").is_null()) cal.start = image.at("start").get<Millis>();
    if (!image.at("end").is_null()) cal.end = image.at("end").get<Millis>();
    for (const auto &row : image.at("rows")) {
        Recurrence recurrence;
        row.at("days").get_to(recurrence.days);
        row.at("hours").get_to(recurrence.hours);
        row.at("minutes").get_to(recurrence.minutes);
        const auto &fields = row.at("fields");
        if (fields.size() != recurrence.fields.size())
            throw std::invalid_argument("invalid compiled recurrence field count");
        for (size_t i = 0; i < fields.size(); ++i)
            for (const auto &range : fields.at(i))
                recurrence.fields[i].push_back({range.at(0).get<int>(), range.at(1).get<int>()});
        cal.recurrences.push_back(std::move(recurrence));
    }
    return RangerValidityScheduleEvaluator(std::make_shared<State>(State{std::move(cal)}));
}

bool RangerValidityScheduleEvaluator::isApplicable(std::int64_t ms) const {
    const auto &cal = state_->calendar;
    if ((cal.start && ms < *cal.start) || (cal.end && ms > *cal.end))
        return false;
    return cal.recurrences.empty() ||
           std::any_of(cal.recurrences.begin(), cal.recurrences.end(),
                       [&](const Recurrence &recurrence) { return recurrence.applies(ms, cal.local); });
}

} // namespace ranger
