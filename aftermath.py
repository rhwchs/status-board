"""Aftermath screening: new reports about an event the board already saw are context, not a new event.

News searches keep returning follow-ups for days (vigils, investigations, hearings, "what we know") that look like several
fresh independent reports. This remembers events the board has already seen and, for a news signal whose headlines are
mostly follow-ups of such an event, lowers the signal to severity 0 (still shown, never counts toward the alert level).
It only ever touches news and social-news signals about past events; official feeds, quakes, FAA, outages and weather are
never screened.
"""
import re

STRONG_RX = re.compile(r"\b(vigil|funeral|mourn\w*|memorial|remember\w*|tribute|testif\w*|hearing|lawsuit|sues?|sued|"
                       r"charged|indicted|sentenced|trial|pleads?|aftermath|what we know|victims?'?s?|survivors?|"
                       r"blames?|blamed|root cause|investigators?|investigation|probe|apolog\w+|"
                       r"(?:days?|weeks?) after|one week|recovery|rebuild\w*|community (?:mourns|reacts|gathers))\b", re.I)
LIVE_RX = re.compile(r"\b(again|second|another|new|fresh|just|breaking|developing|unfolding|now|live updates|"
                     r"minutes ago|ongoing|still)\b", re.I)
STOP = set("""Video Watch Live News Update Updates Breaking What How Why When After Before The This That These Those With Without
Police Report Reports Says Said Man Woman Men Women People Officials State County City Local National World Today Monday Tuesday
Wednesday Thursday Friday Saturday Sunday January February March April June July August September October November December
Times Post Journal Sentinel Press Associated Reuters Daily Herald Tribune Gazette Fox CNN BBC NBC CBS ABC AP""".split())
MIN_AGE = 6 * 3600           # a follow-up needs the original event to be at least this old
LOOKBACK = 7 * 86400


def _clean(title):
    t = re.sub(r"\s+[\u2014\-]\s+[^\u2014\-]{2,60}$", "", title or "")      # drop " — Outlet"
    return t


def tokens(title):
    words = re.findall(r"[A-Za-z][A-Za-z'\-]{3,}", _clean(title))
    out = set()
    for i, w in enumerate(words):
        lw = w.lower()
        if w in STOP or lw in {x.lower() for x in STOP}:
            continue
        out.add(lw)
    return out


def _link_items(s):
    return [l for l in (s.links or []) if l.get("title")]


def screen(sigs, events, now, log=None):
    """Return the signals with follow-up news signals lowered to severity 0. `events` is a persistent dict (JSON-safe)."""
    from dataclasses import replace
    out = []
    ev = events.setdefault("events", [])
    ev[:] = [e for e in ev if now - e["last"] < LOOKBACK]
    for s in sigs:
        if s.kind != "news" or s.severity < 1 or not _link_items(s):
            out.append(s)
            continue
        links = _link_items(s)
        n_now = float((s.meta or {}).get("n_eff") or 0)
        n_follow = 0
        for l in links:
            t = l["title"]
            tk = tokens(t)
            hit = None
            for e in ev:
                if len(tk & set(e["tokens"])) >= 2 and now - e["first"] >= MIN_AGE:
                    hit = e
                    break
            if hit and not LIVE_RX.search(_clean(t)):
                n_follow += 1
            elif STRONG_RX.search(_clean(t)) and not LIVE_RX.search(_clean(t)) and any(
                    len(tk & set(e["tokens"])) >= 2 for e in ev):
                n_follow += 1
        # A story that is still GROWING is not aftermath: coverage rising to (or past) its earlier peak, or climbing back up
        # from a lull, means something new happened (a confirmation, a second wave).
        growing = False
        for e in ev:
            if len(set(tokens(" ".join(l["title"] for l in links))) & set(e["tokens"])) >= 2:
                pk, lo = e.get("peak", 0), e.get("low", 0)
                if n_now and (n_now >= 0.9 * pk or (n_now >= 4 and lo and n_now >= 1.5 * lo)):
                    growing = True
                e["peak"] = max(pk, n_now)
                e["low"] = min(lo, n_now) if lo and n_now < pk else (n_now if n_now >= pk else lo)
                break
        screened = (not growing) and n_follow * 2 > len(links) and not any(x.severity >= 2 for x in sigs
                                                         if x.category == s.category and x.kind in ("gov", "private"))
        if screened:
            if log is not None:
                log.append((now, s.source, s.title, [l["title"] for l in links[:3]]))
            out.append(replace(s, severity=0, title=s.title + " (follow-up coverage of an event already seen)"))
            continue
        # learn: tokens that recur in at least 3 headlines of this cluster describe one event
        cnt = {}
        for l in links:
            for w in tokens(l["title"]):
                cnt[w] = cnt.get(w, 0) + 1
        common = sorted(w for w, c in cnt.items() if c >= 3)
        if len(common) >= 2 and len(links) >= 3:
            for e in ev:
                if len(set(common) & set(e["tokens"])) >= 2:
                    e["last"] = now
                    e["tokens"] = sorted(set(e["tokens"]) | set(common))
                    break
            else:
                ev.append({"tokens": common, "first": now, "last": now, "peak": n_now, "low": 0})
        out.append(s)
    return out
