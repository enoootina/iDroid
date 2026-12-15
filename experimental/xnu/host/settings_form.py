# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed, non-submitting navigation for the empty Settings form on a fresh guest.

Use only labels in a single recognized frame. No typing or submit actions, no
screenshots or raw recognition output. Unknown views have no tap target.
"""
from time import sleep

LABELS = set("settings apple account sign manually device another email phone number continue "
             "airplane bluetooth cellular wifi battery general".split())


def route(detections, width, height):
    words = {}
    for word, (x, y, h) in detections:
        if word in LABELS and 0 < x < width and 0 < y < height and h > 0:
            words.setdefault(word, []).append((x, y, h))

    def pair(left, right, low, high):
        # Distinguish the Apple Account row from descriptive text below it.
        hits = []
        for x, y, h in words.get(right, []):
            if low * height <= y <= high * height and any(
                    0 < x-a < width*.35 and abs(y-b) <= max(h, c)*.65
                    for a, b, c in words.get(left, [])):
                hits.append((x, y))
        return hits[0] if len(hits) == 1 else None

    field = pair("email", "phone", .15, .87)
    if field and any(y > field[1] for x,y,h in words.get("continue", [])):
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


def verify_form(read, recognize, tap):
    expected = "settings"
    for attempt in range(12):
        image = read()
        stage, target = "unknown", None
        for mode in (0, 2, 3, 1):
            stage, target = route(recognize(image, mode), *image.size)
            if stage != "unknown":
                break
        print("XNU_FORM expected=%s visible=%s" % (expected, stage))
        if stage == "manual_form":
            if expected == "settings":
                raise RuntimeError("unexpected starting view")
            print("XNU_FORM empty_form_seen=1 typed=0 submitted=0")
            return
        if stage == expected and target is not None:
            tap(target)
            expected = {"settings": "account_options", "account_options": "manual_form"}[expected]
            sleep(4)
        else:
            sleep(2)
    raise RuntimeError("form check could not confirm "+expected)
