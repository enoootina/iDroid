# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from unittest.mock import patch
from wifi_setup import connect, stats, view


class NetworkTest(unittest.TestCase):
    size = 844, 1976
    top = [(x,(200,300+i*90,30)) for i,x in enumerate(("settings","airplane","wifi","bluetooth"))]
    radio = [("wifi",(400,150,30)), ("networks",(180,540,20))]
    ap = radio + [("asoftware",(190,610,28))]
    event = b'wifi: user: the guest joined "ASoftware" (open, no key given)'

    def test_fresh_events(self):
        data = self.event+b"\nwifi: user: DHCP: ACK of guest\n, DNS: 34 queries, 29 answers"
        self.assertEqual(stats(data),(1,1,1,34,29,None))
        data += b"\nwifi: user: the guest left the network"
        self.assertEqual(stats(data),(0,0,0,0,0,None))
        self.assertEqual(stats(data+self.event),(1,0,0,0,0,None))

    def test_lease_and_quality(self):
        data = self.event + b"\nwifi: user: DHCP: iOS sends DISCOVER"
        self.assertEqual(stats(data)[2],0)
        data += b"\nONEIOS WIFI: en0 link quality 100\nwifi: user: DHCP: ACK of guest"
        self.assertEqual(stats(data)[2:],(1,0,0,100))
        data += b"\nwifi: user: DHCP: NAK of guest"
        self.assertEqual(stats(data)[2],0)
        self.assertIsNone(stats(self.event+b"ONEIOS WIFI: en0 link quality 1000")[5])

    def test_name_and_location(self):
        self.assertEqual(view(self.ap,*self.size),("network",(190,610)))
        self.assertEqual(view(self.radio+[("a",(112,610,28)),("software",(190,610,28))],*self.size)[0],"network")
        for words in [self.radio, self.radio+[("software",(180,600,28))], self.ap*2,
                      self.ap+[("password",(100,90,40))], self.top*2]:
            self.assertIsNone(view(words,*self.size)[1])

    @patch("wifi_setup.sleep")
    def test_no_repeated_taps(self, sleep):
        seq = iter([self.top,self.top,self.ap,self.ap,self.ap,self.ap,self.top])
        events = iter([(0,0)]*5 + [(1,0),(1,4),(1,4)])
        taps = []
        def read():
            self.words = next(seq)
            return self
        connect(read,lambda img,m:img.words,taps.append,lambda:taps.append("back"),lambda:next(events))
        self.assertEqual(taps,[(200,480),(190,610),"back"])

    @patch("wifi_setup.sleep")
    def test_stable_recovery_after_lost_tap(self,sleep):
        taps = []
        shifted = self.radio + [("asoftware",(190,500,28))]
        seq = iter([self.top, shifted]+[self.ap]*8+[self.top])
        def read():
            self.words = next(seq)
            return self
        connect(read,lambda img,m:img.words,taps.append,lambda:taps.append("back"),
                lambda:(1,1) if len(taps) >= 3 else (0,0))
        self.assertEqual(taps,[(200,480),(190,610),(354,610),"back"])

    @patch("wifi_setup.sleep")
    def test_stop_before_retry_on_async_join(self,sleep):
        taps = []
        seq = iter([self.top,self.ap,self.ap,self.ap,self.top])
        events = iter([(0,0),(0,0),(0,0),(1,0),(1,1),(1,1)])
        def read():
            self.words = next(seq)
            return self
        connect(read,lambda img,m:img.words,taps.append,lambda:taps.append("back"),lambda:next(events))
        self.assertEqual(taps,[(200,480),"back"])

    @patch("wifi_setup.sleep")
    def test_no_connection(self,sleep):
        taps = []
        with self.assertRaises(RuntimeError):
            connect(lambda:self,lambda img,m:self.top,taps.append,None,lambda:(0,0))
        self.assertEqual(taps,[(200,480)])


if __name__ == "__main__":
    unittest.main()
