import unittest,json
from pathlib import Path
from cloudguard import audit
class Rules(unittest.TestCase):
    def test_demo(self):
        r=audit(json.loads(Path("demo.json").read_text()))
        self.assertEqual(len(r),10)
        self.assertEqual(sum(x["status"]=="FAIL" for x in r),5)
    def test_unknown(self):
        self.assertEqual(audit({"users":[{"name":"u","mfa":None}]})[0]["status"],"UNKNOWN")
    def test_ipv6(self):
        r=audit({"groups":[{"name":"g","rules":[{"IpProtocol":"-1","Ipv6Ranges":[{"CidrIpv6":"::/0"}]}]}]})
        self.assertEqual(next(x for x in r if x["control"]=="EC2-ADMIN-INGRESS")["status"],"FAIL")
    def test_policy(self):
        r=audit({"policies":[{"name":"p","document":{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}}]})
        self.assertEqual(r[0]["status"],"PASS")
    def test_missing_bucket(self):
        r=audit({"buckets":[{"name":"b"}]})
        self.assertTrue(all(x["status"]=="UNKNOWN" for x in r if x["resource"]=="b"))
