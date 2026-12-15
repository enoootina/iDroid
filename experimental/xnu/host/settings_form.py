# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed, non-submitting navigation for the empty Settings form on a fresh guest.

Use only labels in a single recognized frame. No typing or submit actions, no
screenshots or raw recognition output. Unknown views have no tap target.
"""
from time import sleep
from PIL import ImageChops

LABELS = set("settings apple account sign manually device another email phone number continue "
             "airplane bluetooth cellular wifi battery general loading unable unavailable failed verification error cancel account forgotten forgot nearby family child icloud services create".split())


def route(detections, width, height):
    words = {}
    for word, (x, y, h) in detections:
        if word in LABELS and 0 < x < width and 0 < y < height and h > 0:
            words.setdefault(word, []).append((x, y, h))

    def pair(left, right, low, high, passive=False):
        # Distinguish the Apple Account row from descriptive text below it.
        hits = []
        for x, y, h in words.get(right, []):
            if low * height <= y <= high * height and any(
                    0 < x-a < width*.35 and abs(y-b) <= max(h, c)*.65
                    for a, b, c in words.get(left, [])):
                hits.append((x, y))
        # A field name can occur in the explanation AND the field. Only
        # a read-only observation may match both. Taps still require uniqueness.
        if passive and hits:
            return min(hits,key=lambda p:p[1])
        return hits[0] if len(hits) == 1 else None

    field = pair("email", "phone", .15, .87, passive=True)
    if field and any(y > field[1] for x,y,h in words.get("continue", [])):
        return "manual_form", None
    # On a narrow display the keyboard can hide Continue. Confirm the
    # specific alternative controls below the field and the account title.
    if field and pair("apple", "account", .08, .51, passive=True) and any(
            y > field[1] for tag in ("forgot","forgotten") for x,y,h in words.get(tag, [])):
        return "manual_form", None
    if ("email" in words or "phone" in words) and "continue" in words:
        return "unknown", None
    manual = pair("sign", "manually", .25, .95)
    if manual and ("device" in words or "another" in words):
        return "account_options", manual
    title = any(y < height*.25 for _,y,_ in words.get("settings", []))
    row = pair("apple", "account", .08, .51)
    sections = {"airplane", "wifi", "bluetooth", "cellular", "battery", "general"}
    if title and row and len(sections & words.keys()) >= 2:
        return "settings", row
    return "unknown", None


def identify(image, recognize, expected):
    # A sheet on the inner display can leave the underlying settings labels
    # visible. Never stop at that background while waiting for the sheet.
    best = ("unknown", None)
    rank = {"unknown": 0, "settings": 1, "account_options": 2, "manual_form": 3}
    seen = set()
    observed = []
    for mode in (0, 2, 3, 1, 4):
        found = list(recognize(image, mode))
        seen.update(word for word, _ in found)
        observed.extend(found)
        match = route(found, *image.size)
        if rank[match[0]] > rank[best[0]]:
            best = match
        if best[0] == "manual_form" or (best[0] == expected and expected != "manual_form"):
            break
    if {"internet","connect"} <= seen:
        return "offline", None
    if seen & {"unable", "unavailable", "failed", "error"}:
        return "error", None
    if expected == "manual_form" and best[0] == "unknown":
        # All detections come from the same frame. Never tap a composite.
        if route(observed, *image.size)[0] == "manual_form":
            return "manual_form", None
        print("XNU_FORM_HINT title=%d email=%d phone=%d continue_label=%d recovery=%d family=%d" %
              ({"apple","account"} <= seen, "email" in seen, "phone" in seen,
               "continue" in seen, bool({"forgotten","forgot"} & seen), {"family","child"} <= seen))
    if best[0] == "settings" and seen & {"manually", "continue", "cancel", "nearby", "forgotten"}:
        return "obscured", None
    return best


def compare_layers(before, after):
    """Measure how much of the change a uniform brightness shift explains.
    Never record pixels. Fit after = a * before + b on a small luminance grid.
    The residual is a visual indicator, not proof of any application state."""
    xs = before.resize((96,128)).tobytes()
    ys = after.resize((96,128)).tobytes()
    n = len(xs)
    mx, my = sum(xs)/n, sum(ys)/n
    variance = sum((x-mx)**2 for x in xs)
    if variance < 1:
        return -1,-1
    gain = sum((x-mx)*(y-my) for x,y in zip(xs,ys))/variance
    residual = sum(abs(y-my-gain*(x-mx))>14 for x,y in zip(xs,ys))
    return round(gain*100), round(residual*10000/n)


def verify_form(read, recognize, tap):
    expected = "settings"
    previous = None
    for attempt in range(12):
        image = read()
        stage, target = identify(image, recognize, expected)
        delta = -1
        if previous is not None and hasattr(image,"mode"):
            delta = sum(ImageChops.difference(image,previous).histogram()[22:])
            gain, residual = compare_layers(previous,image)
            print("XNU_LAYER gain_pct=%d residual_per_10000=%d" % (gain,residual))
        print("XNU_FORM expected=%s visible=%s changed_pixels=%d" % (expected,stage,delta))
        if stage in {"error","offline"}:
            raise RuntimeError("error prompt, no action taken")
        if stage == "manual_form":
            if expected == "settings":
                raise RuntimeError("unexpected starting view")
            print("XNU_FORM empty_form_seen=1 typed=0 submitted=0")
            return
        if stage == expected and target is not None:
            previous = image
            tap(target)
            expected = {"settings": "account_options", "account_options": "manual_form"}[expected]
            sleep(5)
        elif expected == "account_options" and stage == "settings" and 0 <= delta < 1600 and attempt >= 5:
            # One fresh visit from the desktop is permitted by the caller.
            # Do not replay a tap against the unchanged view.
            return "unchanged"
        else:
            sleep(2)
    raise RuntimeError("form check could not confirm "+expected)
