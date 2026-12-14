#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <unicode/timezone.h>

namespace ranger::calendar {

using Seconds = std::chrono::seconds;
using Instant = std::chrono::time_point<std::chrono::system_clock, Seconds>;

inline Instant instant(std::int64_t millis) {
    // Java timestamps before the epoch still belong to the preceding second.
    return Instant(Seconds(millis / 1000 - (millis % 1000 < 0)));
}

// Proleptic Gregorian labels, with a one-based month.
struct Civil {
    std::int64_t year;
    int month, day, hour = 0, minute = 0, second = 0;

    bool operator<(const Civil& other) const;
    bool operator!=(const Civil& other) const;
};

// Share immutable zone rules, never a mutable ICU calendar, between readers.
class Zone {
public:
    explicit Zone(const std::string& id);
    static Zone local();
    static Zone fixed(int seconds);
    static const Zone& utc();

    std::string name() const;
    int offset(Instant at) const;
    Civil at(Instant at) const;
    Instant resolve(const Civil& local) const;

private:
    std::shared_ptr<const icu::TimeZone> rules_;
};

} // namespace ranger::calendar
