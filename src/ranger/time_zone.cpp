#include "ranger/time_zone.hpp"

#include <unicode/gregocal.h>
#include <unicode/locid.h>
#include <unicode/unistr.h>

#include <cmath>
#include <cstdlib>
#include <stdexcept>
#include <tuple>

namespace ranger::calendar {
namespace {

void check(UErrorCode status) {
    if (U_FAILURE(status))
        throw std::invalid_argument(std::string("ICU calendar: ") + u_errorName(status));
}

auto fields(const Civil& c) {
    return std::tie(c.year, c.month, c.day, c.hour, c.minute, c.second);
}

// A calendar is transient scratch space. Every conversion sets either all
// wall-time fields or the complete instant before reading a result.
icu::GregorianCalendar& calendarFor(const icu::TimeZone& zone) {
    thread_local auto cal = [] {
        UErrorCode status = U_ZERO_ERROR;
        auto value = std::make_unique<icu::GregorianCalendar>(
            *icu::TimeZone::getGMT(), icu::Locale::getRoot(), status);
        check(status);
        // The Ranger parser already handles the Julian/Gregorian cutover.
        value->setGregorianChange(U_DATE_MIN, status);
        check(status);
        value->setLenient(true);
        value->setRepeatedWallTimeOption(UCAL_WALLTIME_LAST);
        value->setSkippedWallTimeOption(UCAL_WALLTIME_LAST);
        return value;
    }();
    if (cal->getTimeZone() != zone)
        cal->setTimeZone(zone);
    return *cal;
}

icu::TimeZone* loadZone(std::string id) {
    if (id == "localtime" || id == "/etc/localtime") return icu::TimeZone::createDefault();
    // Read fixed-offset identifiers in previously compiled snapshots.
    if (id.compare(0, 9, "Fixed/UTC") == 0) id.replace(0, 9, "GMT");
    if (id == "UTC0") id = "UTC";
    return icu::TimeZone::createTimeZone(icu::UnicodeString::fromUTF8(id));
}

} // namespace

bool Civil::operator<(const Civil& other) const { return fields(*this) < fields(other); }
bool Civil::operator!=(const Civil& other) const { return fields(*this) != fields(other); }

Zone::Zone(const std::string& id) : rules_(loadZone(id)) {
    if (!rules_) throw std::bad_alloc();
    // ICU returns a sentinel with zero offset when it cannot resolve an ID.
    if (*rules_ == icu::TimeZone::getUnknown())
        throw std::invalid_argument("unknown ICU time zone: " + id);
}

const Zone& Zone::utc() {
    static const Zone utc("UTC");
    return utc;
}

Zone Zone::fixed(int seconds) {
    if (seconds % 3600 != 0) throw std::invalid_argument("expected a whole-hour fixed zone");
    return Zone(std::string(seconds < 0 ? "GMT" : "GMT+") + std::to_string(seconds / 3600));
}

Zone Zone::local() {
    const char* setting = std::getenv("TZ");
    if (!setting) return Zone("localtime");
    std::string id(setting[0] == ':' ? setting + 1 : setting);
    if (id.empty()) return utc();
    const std::string prefix = "/usr/share/zoneinfo/";
    if (id.compare(0, prefix.size(), prefix) == 0) id.erase(0, prefix.size());
    return Zone(id);
}

std::string Zone::name() const {
    icu::UnicodeString id;
    std::string utf8;
    rules_->getID(id).toUTF8String(utf8);
    return utf8;
}

int Zone::offset(Instant time) const {
    UErrorCode status = U_ZERO_ERROR;
    int32_t raw = 0, dst = 0;
    rules_->getOffset(static_cast<UDate>(time.time_since_epoch().count()) * 1000, false, raw, dst, status);
    check(status);
    return (raw + dst) / 1000;
}

Civil Zone::at(Instant time) const {
    UErrorCode status = U_ZERO_ERROR;
    auto& cal = calendarFor(*rules_);
    const UDate millis = static_cast<UDate>(time.time_since_epoch().count()) * 1000;
    cal.setTime(millis, status);
    check(status);
    if (cal.getTime(status) != millis)
        throw std::out_of_range("instant outside ICU calendar range");
    Civil date{cal.get(UCAL_EXTENDED_YEAR, status),
               cal.get(UCAL_MONTH, status) + 1, cal.get(UCAL_DATE, status),
               cal.get(UCAL_HOUR_OF_DAY, status), cal.get(UCAL_MINUTE, status), cal.get(UCAL_SECOND, status)};
    check(status);
    return date;
}

Instant Zone::resolve(const Civil& local) const {
    UErrorCode status = U_ZERO_ERROR;
    auto& cal = calendarFor(*rules_);
    if (local.year < cal.getMinimum(UCAL_EXTENDED_YEAR) || local.year > cal.getMaximum(UCAL_EXTENDED_YEAR))
        throw std::out_of_range("year outside ICU calendar range");
    cal.clear();
    cal.set(UCAL_EXTENDED_YEAR, static_cast<int32_t>(local.year));
    cal.set(UCAL_MONTH, local.month - 1);
    cal.set(UCAL_DATE, local.day);
    cal.set(UCAL_HOUR_OF_DAY, local.hour);
    cal.set(UCAL_MINUTE, local.minute);
    cal.set(UCAL_SECOND, local.second);
    const auto value = cal.getTime(status);
    check(status);
    return Instant(Seconds(std::llround(value / 1000)));
}

} // namespace ranger::calendar
