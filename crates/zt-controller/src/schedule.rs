//! Weekly schedules for time-based access.
//!
//! A schedule is a time zone and a list of windows such as "Monday to Friday,
//! 08:00 to 18:00". A rule with a schedule grants access only inside a
//! window. The controller evaluates schedules when it compiles policy; grants
//! carry the end of the current window, so a device drops them on time even
//! if it cannot reach the controller.

use jiff::Timestamp;
use jiff::civil::{Date, Weekday};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

/// Day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Day {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Day {
    fn of(w: Weekday) -> Day {
        match w {
            Weekday::Monday => Day::Mon,
            Weekday::Tuesday => Day::Tue,
            Weekday::Wednesday => Day::Wed,
            Weekday::Thursday => Day::Thu,
            Weekday::Friday => Day::Fri,
            Weekday::Saturday => Day::Sat,
            Weekday::Sunday => Day::Sun,
        }
    }
}

/// A daily window on some days.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// Days the window opens.
    pub days: Vec<Day>,
    /// Opening time, `HH:MM`.
    pub start: String,
    /// Closing time, `HH:MM` after `start`, or `24:00` for midnight.
    pub end: String,
}

/// A weekly schedule in a time zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// IANA time zone, such as `Asia/Riyadh`.
    pub tz: String,
    /// Access is allowed inside any of these.
    pub windows: Vec<Window>,
}

fn minutes(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    if m >= 60 || h > 24 || (h == 24 && m != 0) {
        return None;
    }
    Some(h * 60 + m)
}

/// Where a schedule stands at a moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// If a window is open now: when it closes (Unix seconds).
    pub open_until: Option<i64>,
    /// The next time the schedule opens or closes.
    pub next_change: Option<i64>,
}

impl Schedule {
    /// Checks the time zone and the windows.
    pub fn validate(&self) -> Result<(), String> {
        TimeZone::get(&self.tz).map_err(|_| format!("unknown time zone {:?}", self.tz))?;
        if self.windows.is_empty() || self.windows.len() > 32 {
            return Err("a schedule needs 1 to 32 windows".into());
        }
        for w in &self.windows {
            if w.days.is_empty() {
                return Err("each window needs at least one day".into());
            }
            let (Some(a), Some(b)) = (minutes(&w.start), minutes(&w.end)) else {
                return Err(format!("times are HH:MM: {:?} to {:?}", w.start, w.end));
            };
            if a >= b || a == 24 * 60 {
                return Err(format!("{} to {} is not a window", w.start, w.end));
            }
        }
        Ok(())
    }

    /// Open intervals (Unix seconds) that touch the days around `now`,
    /// merged where they meet.
    fn intervals(&self, now: i64) -> Option<Vec<(i64, i64)>> {
        let tz = TimeZone::get(&self.tz).ok()?;
        let today = Timestamp::from_second(now)
            .ok()?
            .to_zoned_datetime(tz.clone())
            .date();
        let at = |d: Date, min: u32| -> Option<i64> {
            let (d, min) = if min == 24 * 60 {
                (d.tomorrow().ok()?, 0)
            } else {
                (d, min)
            };
            let dt = d.at((min / 60) as i8, (min % 60) as i8, 0, 0);
            Some(
                dt.to_zoned_datetime(tz.clone())
                    .ok()?
                    .timestamp()
                    .as_second(),
            )
        };
        let mut v = Vec::new();
        let mut day = today.yesterday().ok()?;
        for _ in 0..9 {
            for w in &self.windows {
                if !w.days.contains(&Day::of(day.weekday())) {
                    continue;
                }
                let (Some(a), Some(b)) = (minutes(&w.start), minutes(&w.end)) else {
                    continue;
                };
                if let (Some(s), Some(e)) = (at(day, a), at(day, b))
                    && s < e
                {
                    v.push((s, e));
                }
            }
            day = day.tomorrow().ok()?;
        }
        v.sort();
        let mut merged: Vec<(i64, i64)> = Vec::new();
        for (s, e) in v {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        Some(merged)
    }

    /// Whether the schedule is open at `now`, until when, and when it next
    /// changes. A schedule that cannot be evaluated is closed.
    pub fn state(&self, now: i64) -> State {
        let Some(iv) = self.intervals(now) else {
            return State {
                open_until: None,
                next_change: None,
            };
        };
        let open_until = iv
            .iter()
            .find(|(s, e)| *s <= now && now < *e)
            .map(|(_, e)| *e);
        let next_start = iv.iter().map(|(s, _)| *s).find(|s| *s > now);
        State {
            open_until,
            next_change: match (open_until, next_start) {
                (Some(e), _) => Some(e),
                (None, s) => s,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> i64 {
        s.parse::<Timestamp>().unwrap().as_second()
    }

    fn office(tz: &str) -> Schedule {
        Schedule {
            tz: tz.into(),
            windows: vec![Window {
                days: vec![Day::Mon, Day::Tue, Day::Wed, Day::Thu, Day::Fri],
                start: "08:00".into(),
                end: "18:00".into(),
            }],
        }
    }

    #[test]
    fn office_hours_in_riyadh() {
        // Riyadh is UTC+3 all year
        let s = office("Asia/Riyadh");
        assert!(s.validate().is_ok());
        // Tuesday 2026-12-15 10:00 Riyadh = 07:00Z
        let st = s.state(ts("2026-12-15T07:00:00Z"));
        assert_eq!(st.open_until, Some(ts("2026-12-15T15:00:00Z")));
        assert_eq!(st.next_change, st.open_until);
        // Tuesday 19:00 Riyadh: closed, opens Wednesday 08:00
        let st = s.state(ts("2026-12-15T16:00:00Z"));
        assert_eq!(st.open_until, None);
        assert_eq!(st.next_change, Some(ts("2026-12-16T05:00:00Z")));
        // Friday evening: next opening is Monday
        let st = s.state(ts("2026-12-18T16:00:00Z"));
        assert_eq!(st.next_change, Some(ts("2026-12-21T05:00:00Z")));
    }

    #[test]
    fn windows_that_meet_merge_across_midnight() {
        let s = Schedule {
            tz: "UTC".into(),
            windows: vec![
                Window {
                    days: vec![Day::Mon],
                    start: "22:00".into(),
                    end: "24:00".into(),
                },
                Window {
                    days: vec![Day::Tue],
                    start: "00:00".into(),
                    end: "02:00".into(),
                },
            ],
        };
        assert!(s.validate().is_ok());
        // Monday 2026-12-14 23:00Z
        let st = s.state(ts("2026-12-14T23:00:00Z"));
        assert_eq!(st.open_until, Some(ts("2026-12-15T02:00:00Z")));
    }

    #[test]
    fn daylight_saving_is_followed() {
        // New York switched to EST on 2026-11-01
        let s = office("America/New_York");
        let st = s.state(ts("2026-11-02T14:00:00Z")); // Monday 09:00 EST
        assert_eq!(st.open_until, Some(ts("2026-11-02T23:00:00Z")));
        let st = s.state(ts("2026-10-26T13:00:00Z")); // Monday 09:00 EDT
        assert_eq!(st.open_until, Some(ts("2026-10-26T22:00:00Z")));
    }

    #[test]
    fn bad_schedules_are_refused() {
        let mut s = office("Mars/Olympus");
        assert!(s.validate().is_err());
        s.tz = "UTC".into();
        s.windows[0].end = "07:00".into();
        assert!(s.validate().is_err());
        s.windows[0].end = "25:00".into();
        assert!(s.validate().is_err());
        s.windows[0].end = "18:00".into();
        s.windows[0].days.clear();
        assert!(s.validate().is_err());
    }
}
