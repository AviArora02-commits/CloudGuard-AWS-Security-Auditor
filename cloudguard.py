"""Read-only AWS configuration audit."""
import argparse, json
from pathlib import Path

def audit(s):
    out=[]
    def check(control, resource, ok, fix, severity="HIGH"):
        out.append(dict(control=control, resource=resource, status="UNKNOWN" if ok is None else "PASS" if ok else "FAIL", severity=severity, remediation=fix))
    for u in s.get("users",[]):
        check("IAM-MFA",u["name"],u.get("mfa"),"Enable MFA for console users.")
    for p in s.get("policies",[]):
        d=p.get("document")
        statements=d.get("Statement",[]) if d else []
        if isinstance(statements,dict): statements=[statements]
        def star(x): return x=="*" or isinstance(x,list) and "*" in x
        risky=any(x.get("Effect")=="Allow" and star(x.get("Action")) and star(x.get("Resource")) for x in statements)
        check("IAM-WILDCARD",p["name"],None if d is None else not risky,"Scope policy actions and resources.")
    for b in s.get("buckets",[]):
        for key,control,fix in [("block","S3-BLOCK","Enable all four public access blocks."),("private_policy","S3-POLICY","Review public bucket policy."),("encrypted","S3-ENC","Verify default encryption.")]:
            check(control,b["name"],b.get(key),fix)
    check("S3-ACCOUNT-BLOCK","account",s.get("account_block"),"Enable account public access block.")
    for g in s.get("groups",[]):
        rules=g.get("rules")
        risky=False
        for r in rules or []:
            public=any(x.get("CidrIp")=="0.0.0.0/0" for x in r.get("IpRanges",[])) or any(x.get("CidrIpv6")=="::/0" for x in r.get("Ipv6Ranges",[]))
            ports=r.get("IpProtocol") in ("tcp","6") and any(r.get("FromPort",65536)<=p<=r.get("ToPort",-1) for p in (22,3389))
            risky |= public and (ports or r.get("IpProtocol")=="-1")
        check("EC2-ADMIN-INGRESS",g["name"],None if rules is None else not risky,"Restrict SSH/RDP or use Session Manager.")
    for v in s.get("volumes",[]):
        check("EBS-ENC",v["name"],v.get("encrypted"),"Use encrypted volumes.","MEDIUM")
    check("TRAIL-LOGGING","selected region",s.get("trail"),"Enable logging multi-region trail.")
    for err in s.get("errors",[]):
        check("COLLECTION",err,None,"Review audit permissions and retry.","MEDIUM")
    return out

def collect(session,region):
    from botocore.exceptions import BotoCoreError,ClientError
    s={"users":[],"policies":[],"buckets":[],"groups":[],"volumes":[],"errors":[]}
    def call(label,fn,**kw):
        try: return fn(**kw)
        except (BotoCoreError,ClientError):
            s["errors"].append(label); return None
    def pages(c,op,key,**kw):
        try:
            if c.can_paginate(op): return [x for p in c.get_paginator(op).paginate(**kw) for x in p.get(key,[])]
            return getattr(c,op)(**kw).get(key,[])
        except (BotoCoreError,ClientError):
            s["errors"].append(op); return None
    iam=session.client("iam")
    for u in pages(iam,"list_users","Users") or []:
        n=u["UserName"]
        try: iam.get_login_profile(UserName=n)
        except iam.exceptions.NoSuchEntityException: continue
        except (BotoCoreError,ClientError):
            s["errors"].append("login profile: "+n); continue
        m=pages(iam,"list_mfa_devices","MFADevices",UserName=n)
        s["users"].append({"name":n,"mfa":None if m is None else bool(m)})
    for p in pages(iam,"list_policies","Policies",Scope="Local") or []:
        d=call("policy version",iam.get_policy_version,PolicyArn=p["Arn"],VersionId=p["DefaultVersionId"])
        s["policies"].append({"name":p["PolicyName"],"document":d["PolicyVersion"]["Document"] if d else None})
    def block(d):
        return all(d.get(k,False) for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"))
    account=call("identity",session.client("sts").get_caller_identity)
    if account:
        a=call("account block",session.client("s3control",region_name=region).get_public_access_block,AccountId=account["Account"])
        s["account_block"]=block(a["PublicAccessBlockConfiguration"]) if a else None
    s3=session.client("s3",region_name=region)
    for b in pages(s3,"list_buckets","Buckets") or []:
        n=b["Name"]; item={"name":n}
        loc=call("bucket location",s3.get_bucket_location,Bucket=n)
        if loc is not None:
            br=loc.get("LocationConstraint") or "us-east-1"
            c=session.client("s3",region_name="eu-west-1" if br=="EU" else br)
            for key,fn,parse,missing,default in [
                ("block",c.get_public_access_block,lambda d:block(d["PublicAccessBlockConfiguration"]),"NoSuchPublicAccessBlockConfiguration",False),
                ("private_policy",c.get_bucket_policy_status,lambda d:not d["PolicyStatus"]["IsPublic"],"NoSuchBucketPolicy",True),
                ("encrypted",c.get_bucket_encryption,lambda d:bool(d["ServerSideEncryptionConfiguration"]["Rules"]),"ServerSideEncryptionConfigurationNotFoundError",False)]:
                try: item[key]=parse(fn(Bucket=n))
                except ClientError as e: item[key]=default if e.response["Error"]["Code"]==missing else None
                except BotoCoreError: item[key]=None
        s["buckets"].append(item)
    ec2=session.client("ec2",region_name=region)
    s["groups"]=[{"name":g["GroupId"],"rules":g["IpPermissions"]} for g in pages(ec2,"describe_security_groups","SecurityGroups") or []]
    s["volumes"]=[{"name":v["VolumeId"],"encrypted":v["Encrypted"]} for v in pages(ec2,"describe_volumes","Volumes") or []]
    ct=session.client("cloudtrail",region_name=region)
    trails=call("trails",ct.describe_trails,includeShadowTrails=True)
    if trails is not None:
        states=[]
        for t in trails.get("trailList",[]):
            if t.get("IsMultiRegionTrail"):
                d=call("trail status",session.client("cloudtrail",region_name=t["HomeRegion"]).get_trail_status,Name=t["TrailARN"])
                states.append(d.get("IsLogging") if d else None)
        s["trail"]=True if True in states else None if None in states else False
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--demo",action="store_true")
    p.add_argument("--profile")
    p.add_argument("--region",default="ap-south-1")
    p.add_argument("--output",default="audit.json")
    a=p.parse_args()
    if a.demo: s=json.loads(Path(__file__).with_name("demo.json").read_text())
    else:
        import boto3
        s=collect(boto3.Session(profile_name=a.profile,region_name=a.region),a.region)
    findings=audit(s)
    report={"mode":"demo" if a.demo else "live","findings":findings,"summary":{k:sum(f["status"]==k for f in findings) for k in ("PASS","FAIL","UNKNOWN")}}
    Path(a.output).write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report["summary"],indent=2))
if __name__=="__main__": main()
