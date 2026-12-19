import io
import unittest
from review import review, check


class ReviewTests(unittest.TestCase):
    def test_sample(self):
        with open("sample.csv") as stream:
            result = review(stream)
        self.assertEqual((result["reviewed"], result["flagged"]), (5, 2))

    def test_ipv6(self):
        self.assertEqual(len(check("a yes allow ::/0 2001:db8::2 tcp 22".split())), 2)

    def test_udp(self):
        self.assertEqual(check("a yes allow any 192.0.2.1 udp 22".split()), ["Any source"])

    def test_bad_inputs(self):
        for value in ("a yes allow bad any tcp 80", "a yes allow any any tcp 65536",
                      "a yes allow any any tcp", "a maybe allow any any tcp 80"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check(value.split())

    def test_header(self):
        with self.assertRaises(ValueError):
            review(io.StringIO("wrong,fields"))
