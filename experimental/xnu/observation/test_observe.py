# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from policy import selected
from observe import summary, unavailable, page


class Filter(unittest.TestCase):
    def test_service_boundaries(self):
        hit = summary(b'com.apple.akd[1] crashed: private\nnotapsd denied\nsecd deny\namsaccountsd failed\n')
        self.assertEqual(hit, {"akd":{"lines":1,"crash":1},"secd":{"lines":1,"denied":1},
                               "amsaccountsd":{"lines":1,"other":1}})

    def test_absence(self):
        self.assertTrue(unavailable("N/A\n"))
        for raw in ("", "noise", "na", "N/A extra"):
            self.assertFalse(unavailable(raw))

    def test_defaults(self):
        plan = {"disable_jobs":["com.apple.adid", "com.apple.appleidsetupd", "com.apple.test"],
                "force_enabled":["com.apple.adid"]}
        self.assertEqual(selected(plan), ["appleidsetupd"])
        self.assertEqual(summary(b"oneios-jobs: com.apple.adid: test"), {})
        self.assertEqual(summary(b"oneios-enable-jobs=com.apple.adid"), {})

    def test_ui(self):
        context = [("about",(50,100,26)),("model",(91,240,26)),("serial",(91,300,26))]
        self.assertEqual(page(context+[("number",(201,302,26))],844,1976),("about",(300,26)))
        self.assertEqual(page(context+[("number",(201,260,26))],844,1976),("unknown",None))
        self.assertEqual(page([("general",(120,360,26))],844,1976),("unknown",None))


if __name__ == "__main__":
    unittest.main()
