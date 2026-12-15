# SPDX-License-Identifier: GPL-3.0-or-later
"""Let the cover profile finish the Home animation before sending more gestures."""
from time import sleep


def confirm_home(read, finger, classify, recognize):
    state = None
    repeats = 0
    for attempt in range(14):
        sleep(4)
        frame = read()
        words = {}
        for mode in (0, 1, 2, 3):
            words.update(recognize(frame,mode))
            if classify(words) == "desktop" and "settings" in words:
                print("XNU_UI desktop_returned=1 settings_roundtrip=PASS")
                return
        state_now = (classify(words), "settings" in words, max(frame.histogram()) * 10 // (frame.width * frame.height))
        repeats = repeats+1 if state_now == state else 0
        state = state_now
        print("XNU_RETURN sample=%d state=%s stable=%d" % (attempt,state[0],repeats))
        if attempt in (5,10) and repeats >= 2:
            if state[2] == 10:
                finger.frame((1,172,1))
                sleep(.1)
                finger.frame((1,172,0))
            else:
                finger.home()
    raise RuntimeError("no desktop after Home")
