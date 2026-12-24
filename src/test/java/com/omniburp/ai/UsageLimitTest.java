package com.omniburp.ai;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The words with which Claude Code and Codex end a run at a limit, and when they say it is over. */
class UsageLimitTest {
    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");
    /** A Thursday. */
    private static final long NOW = at("2026-12-24T14:20");

    private static long at(String local) {
        return LocalDateTime.parse(local).atZone(SEOUL).toInstant().toEpochMilli();
    }

    private static void is(String kind, String until, String message) {
        UsageLimit l = UsageLimit.of(message, NOW, SEOUL);
        assertTrue(l != null, message);
        assertEquals(kind, l.kind(), message);
        assertEquals(until == null ? 0 : at(until), l.resetsAt(), message + " → " + ZonedDateTime.ofInstant(java.time.Instant.ofEpochMilli(l.resetsAt()), SEOUL));
    }

    @Test
    void claude() {
        is("usage", "2026-12-24T15:45", "You've hit your session limit · resets 3:45pm");
        is("usage", "2026-12-24T15:00", "You've hit your session limit · resets 3pm (Asia/Seoul)");
        is("usage", "2026-12-24T18:00", "You've hit your session limit · resets 9am (UTC)");
        is("usage", "2026-12-25T02:00", "You've hit your session limit · resets 2am");
        is("usage", "2026-12-28T00:00", "You've hit your weekly limit · resets Mon 12:00am");
        is("usage", "2026-12-31T09:00", "You've hit your weekly limit · resets Thu 9am");
        is("usage", "2026-12-29T15:00", "You've hit your Opus limit · resets Dec 29 at 3pm");
        is("usage", "2027-01-02T15:00", "You've hit your weekly limit · resets Jan 2, 3pm");
        is("usage", "2026-12-24T15:00", "5-hour limit reached ∙ resets 3pm");
        is("usage", "2026-12-24T14:15", "You've hit your session limit · resets 2:15pm");   // over already, not tomorrow
        is("usage", null, "You've hit your limit");
        long s = at("2026-12-24T16:00") / 1000;
        is("usage", "2026-12-24T16:00", "Claude AI usage limit reached|" + s);
        assertFalse(UsageLimit.of("Claude AI usage limit reached|" + s, NOW, SEOUL).message().contains("|"));
        is("credits", null, "Credit balance is too low");
        is("credits", null, "You've hit your monthly spend limit · /usage-credits to raise it");
        is("busy", null, "API Error: Server is temporarily limiting requests (not your usage limit)");
        is("busy", null, "API Error: Request rejected (429) · this may be a temporary capacity issue. If it persists, check https://status.claude.com.");
        is("busy", null, "API Error: Repeated 529 Overloaded errors. The API is at capacity — this is usually temporary. Try again in a moment.");
    }

    @Test
    void codex() {
        is("usage", "2026-12-24T15:45", "You\u2019ve hit your usage limit. Upgrade to Pro (https://chatgpt.com/explore/pro), visit https://chatgpt.com/settings/usage to purchase more credits or try again at 3:45 PM.");
        is("usage", "2026-12-25T15:45", "You\u2019ve hit your usage limit. Try again at Dec 25th, 2026 3:45 PM.");
        is("usage", "2026-12-24T16:25", "You've hit your usage limit. Try again in 2 hours 5 minutes.");
        is("usage", "2026-12-26T17:20", "You've hit your usage limit. Upgrade to Plus to continue using Codex (https://chatgpt.com/explore/plus), or try again in 2 days 3 hours.");
        is("usage", null, "You\u2019ve hit your usage limit. To get more access now, send a request to your admin or try again later.");
        is("usage", "2026-12-24T15:45", "You\u2019ve hit your usage limit for GPT-6.3. Switch to another model now, or try again at 3:45\u202fPM.");
        is("credits", null, "Your workspace is out of credits. Ask your workspace owner to refill in order to continue.");
        is("credits", null, "You hit your spend cap set by the owner of your workspace. Ask an owner to increase your spend cap to continue.");
        is("credits", null, "Quota exceeded. Check your plan and billing details.");
        is("busy", null, "exceeded retry limit, last status: 429 Too Many Requests, request id: 1");
        is("busy", null, "Selected model is at capacity. Please try a different model.");
        assertEquals(NOW + 1500, UsageLimit.of("Rate limit reached for gpt-6 on tokens per min. Please try again in 1.5s.", NOW, SEOUL).resetsAt());
    }

    @Test
    void otherFailuresAreNotLimits() {
        for (String s : new String[]{"Not logged in · Please run /login", "There's an issue with the selected model (x). It may not exist or you may not have access to it.",
                "The 'x' model is not supported when using Codex with a ChatGPT account.", "API Error: Claude's cyber safeguards flagged this request.", "Prompt is too long", "exit code 1", "", null}) {
            assertNull(UsageLimit.of(s, NOW, SEOUL), s);
        }
        // the model's own summary may speak of limits
        assertFalse(UsageLimit.only("The login has no rate limit reached after 100 attempts. " + "x".repeat(300)));
        assertFalse(UsageLimit.only("Finding: too many requests are accepted."));
        assertTrue(UsageLimit.only("You've hit your session limit · resets 3pm"));
        assertTrue(new ClaudeProvider().accessDenied("There's an issue with the selected model (x)."));
    }
}
