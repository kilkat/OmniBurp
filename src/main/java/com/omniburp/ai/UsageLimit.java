package com.omniburp.ai;

import com.omniburp.util.Text;

import java.time.DateTimeException;
import java.time.DayOfWeek;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.TemporalAdjusters;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The provider will not do more for this account at the moment: nothing is wrong with the run, it can go on later.
 *
 * @param kind     "usage": the plan's allowance is used up and comes back by itself; "credits": someone has to pay or raise a cap
 *                 first; "busy": the provider is overloaded
 * @param message  what the provider said
 * @param resetsAt when it ends, 0 when the provider does not say
 */
record UsageLimit(String kind, String message, long resetsAt) {
    private static final Pattern USAGE = Pattern.compile("(?i)\\b(hit|reached|exceeded) (your|the|its) (?!monthly|spend)[\\w .'-]{0,60}\\blimit\\b|usage limit (reached|exceeded)|\\b(5|five)[- ]hour limit reached|"
            + "\\b(session|weekly|daily|opus|sonnet|haiku|fable|mythos) limit reached|out of (extra )?usage\\b(?! credits)|usage_limit_reached");
    private static final Pattern CREDITS = Pattern.compile("(?i)out of (usage )?credits|credit balance (is )?too low|spend(ing)? (cap|limit)|requires usage credits|quota exceeded|insufficient_quota|usage allocation has been disabled");
    private static final Pattern BUSY = Pattern.compile("(?i)overloaded|\\b529\\b|temporarily limiting requests|request rejected \\(429\\)|status:? 429|too many requests|rate limit (exceeded|reached)|rate_limit_(error|exceeded)|"
            + "\\bat capacity\\b|capacity is unavailable|experiencing high (demand|load)|status:? 503|service unavailable");

    private static final List<String> DAYS = List.of("mon", "tue", "wed", "thu", "fri", "sat", "sun");
    private static final List<String> MONTHS = List.of("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec");
    private static final Pattern EPOCH = Pattern.compile("\\|\\s*(\\d{10}|\\d{13})\\b");
    private static final Pattern WITHIN = Pattern.compile("(?i)\\b(?:again|resets?|retry(?:ing)?|available)\\b[\\w ]{0,20}?\\b(?:in|after) ((?:\\d+(?:\\.\\d+)? ?(?:days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s|ms)\\b[, ]*(?:and )?)+)");
    private static final Pattern AMOUNT = Pattern.compile("(?i)(\\d+(?:\\.\\d+)?) ?(ms|d|h|m|s)");
    private static final Pattern AT = Pattern.compile("(?i)\\b(?:resets?|again)(?: on| at)? +(?:(?<day>mon|tue|wed|thu|fri|sat|sun)[a-z]*,? +|(?<month>jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\.? +(?<date>\\d{1,2})(?:st|nd|rd|th)?(?:,? +(?<year>20\\d\\d))?)?"
            + "(?:,? *(?:at +)?(?<hour>\\d{1,2})(?::(?<minute>\\d\\d))? *(?<half>[ap])\\.?m\\b|,? *(?:at +)?(?<hour24>\\d{1,2}):(?<minute24>\\d\\d))?(?: *\\((?<zone>[\\w/+-]+)\\))?");

    /** Null when the message is about something else. */
    static UsageLimit of(String message, long now, ZoneId zone) {
        if (Text.blank(message)) return null;
        String s = message.replaceAll("[\\u00a0\\u202f\\u2009]", " ").replace('\u2019', '\'');
        String kind = USAGE.matcher(s).find() ? "usage" : CREDITS.matcher(s).find() ? "credits" : BUSY.matcher(s).find() ? "busy" : null;
        return kind == null ? null : new UsageLimit(kind, Text.truncate(message.replaceAll("\\|\\d{10,13}\\b", "").trim(), 600), resetsAt(s, now, zone));
    }

    static UsageLimit of(String message) {
        return of(message, System.currentTimeMillis(), ZoneId.systemDefault());
    }

    /** An answer that consists of the provider's notice instead of the model's words. */
    static boolean only(String answer) {
        String s = answer.trim();
        return s.length() < 300 && s.matches("(?is)^(API Error: |Claude AI |You.ve (hit|reached) your |5-hour limit |Credit balance ).*") && of(s) != null;
    }

    UsageLimit until(long at) {
        return new UsageLimit(kind, message, at);
    }

    private static long resetsAt(String s, long now, ZoneId zone) {
        Matcher m = EPOCH.matcher(s);
        if (m.find()) return millis(Long.parseLong(m.group(1)));
        m = WITHIN.matcher(s);
        if (m.find()) {
            double ms = 0;
            Matcher a = AMOUNT.matcher(m.group(1));
            while (a.find()) {
                ms += Double.parseDouble(a.group(1)) * switch (a.group(2).toLowerCase(Locale.ROOT)) {
                    case "d" -> 86_400_000;
                    case "h" -> 3_600_000;
                    case "m" -> 60_000;
                    case "s" -> 1000;
                    default -> 1;
                };
            }
            return now + (long) ms;
        }
        m = AT.matcher(s);
        while (m.find()) {
            try {
                long t = at(m, now, zone);
                if (t > 0) return t;
            } catch (DateTimeException ignored) {
                // e.g. a zone this JDK does not know
            }
        }
        return 0;
    }

    /** Seconds or milliseconds. */
    static long millis(long epoch) {
        return epoch <= 0 ? 0 : epoch < 100_000_000_000L ? epoch * 1000 : epoch;
    }

    private static long at(Matcher m, long now, ZoneId local) {
        boolean time = m.group("hour") != null || m.group("hour24") != null;
        if (!time && m.group("month") == null) return 0;
        ZonedDateTime n = Instant.ofEpochMilli(now).atZone(m.group("zone") == null ? local : ZoneId.of(m.group("zone")));
        LocalTime t = LocalTime.MIDNIGHT;
        if (m.group("hour") != null) t = LocalTime.of(Integer.parseInt(m.group("hour")) % 12 + (m.group("half").equalsIgnoreCase("p") ? 12 : 0), m.group("minute") == null ? 0 : Integer.parseInt(m.group("minute")));
        else if (time) t = LocalTime.of(Integer.parseInt(m.group("hour24")), Integer.parseInt(m.group("minute24")));
        // clock times are rounded, so one that has just passed is not tomorrow's
        ZonedDateTime past = n.minus(Duration.ofMinutes(15));
        if (m.group("month") != null) {
            LocalDate d = LocalDate.of(m.group("year") == null ? n.getYear() : Integer.parseInt(m.group("year")), MONTHS.indexOf(m.group("month").toLowerCase(Locale.ROOT)) + 1, Integer.parseInt(m.group("date")));
            ZonedDateTime r = d.atTime(t).atZone(n.getZone());
            if (m.group("year") == null && r.isBefore(n.minusDays(2))) r = r.plusYears(1);
            return r.toInstant().toEpochMilli();
        }
        ZonedDateTime r = n.with(t);
        if (m.group("day") != null) {
            r = r.with(TemporalAdjusters.nextOrSame(DayOfWeek.of(DAYS.indexOf(m.group("day").toLowerCase(Locale.ROOT)) + 1)));
            if (r.isBefore(past)) r = r.plusWeeks(1);
        } else if (r.isBefore(past)) {
            r = r.plusDays(1);
        }
        return r.toInstant().toEpochMilli();
    }
}
