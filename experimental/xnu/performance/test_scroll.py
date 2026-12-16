# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from scroll import summarize


class Checks(unittest.TestCase):
    def test_isolate(self):
        self.assertEqual(summarize([0,1000000,1010000,1020000,1040000],1000000,1040000),(3,75.0,10000))

    def test_pause(self):
        self.assertEqual(summarize([0,16000,32000,52000,240000],0,1000000),(5,5.0,188000))

    def test_idle(self):
        self.assertEqual(summarize([],0,90000),(0,0.0,-1))


if __name__=='__main__':
    unittest.main()
