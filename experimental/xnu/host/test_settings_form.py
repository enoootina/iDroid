# SPDX-License-Identifier: GPL-3.0-or-later
from settings_form import route, verify_form, identify, compare_layers
from PIL import Image
from unittest.mock import patch
import unittest


def line(y, *words):
    return [(word, (150+115*i, y, 22)) for i, word in enumerate(words)]


class NavigationTest(unittest.TestCase):
    size = 1312, 1456
    top = line(130, "settings") + line(250, "apple", "account") + line(500, "wifi") + line(600,"bluetooth")
    options = line(450,"another","device") + line(850,"sign","in","manually")
    form = line(650,"email","or","phone") + line(1020,"continue")

    def test_locations(self):
        self.assertEqual(route(self.top,*self.size), ("settings",(265,250)))
        self.assertEqual(route(self.options,*self.size), ("account_options",(380,850)))
        self.assertEqual(route(self.form,*self.size), ("manual_form",None))

    def test_sheet_over_root(self):
        def detector(image,mode):
            return self.top + (self.options if mode==4 else [])
        self.assertEqual(identify(self,detector,"account_options"),("account_options",(380,850)))
        self.assertEqual(identify(self,lambda img,m:self.top+line(850,"cancel"),"account_options"),
                         ("obscured",None))
        self.assertEqual(identify(self,lambda img,m:self.top+line(850,"unable"),"settings"),
                         ("error",None))

    def test_repeated_field_and_keyboard(self):
        title = line(400,"apple","account")
        field = line(550,"email","or","phone")
        self.assertEqual(route(field+self.form,*self.size),("manual_form",None))
        self.assertEqual(route(title+field+line(850,"forgot"),*self.size),("manual_form",None))
        self.assertEqual(route(field+line(850,"forgot"),*self.size),("unknown",None))
        layered = lambda img,mode: field if mode == 0 else line(850,"continue")
        self.assertEqual(identify(self,layered,"manual_form"),("manual_form",None))
        self.assertEqual(identify(self,lambda img,mode:self.form+line(400,"connect","internet"),"manual_form"),
                         ("offline",None))

    def test_dim_and_panel(self):
        source = Image.linear_gradient("L").resize((96,128))
        dim = source.point(lambda p:p*.6)
        self.assertEqual(compare_layers(source,dim),(60,0))
        dim.paste(240,(24,32,72,96))
        self.assertGreater(compare_layers(source,dim)[1],2000)

    def test_unrecognized_or_ambiguous_never_taps(self):
        for words in [[], line(920,"continue"), line(450,"sign","in","manually"),
                      self.top + line(320,"apple","account"), self.options + line(930,"sign","manually"),
                      line(500,"phone") + line(1000,"continue") + self.top]:
            self.assertEqual(route(words,*self.size), ("unknown",None))

    @patch("settings_form.sleep")
    def test_stale_frames_do_not_repeat_taps(self, sleep):
        seq = iter([self.top,self.top,self.options,self.options,self.form])
        taps = []
        def read():
            self.words = next(seq)
            return self
        verify_form(read,lambda img,mode:img.words,taps.append)
        self.assertEqual(taps,[(265,250),(380,850)])

    @patch("settings_form.sleep")
    def test_stop_if_no_form(self, sleep):
        taps = []
        with self.assertRaises(RuntimeError):
            verify_form(lambda:self,lambda img,mode:self.top,taps.append)
        self.assertEqual(taps,[(265,250)])


if __name__ == "__main__":
    unittest.main()
