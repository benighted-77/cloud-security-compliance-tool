from datetime import datetime , timezone
import aws_engine

engine = aws_engine.cloud_engine()


def password_policy_audit():
    password = engine.fetch_password_policy()
    
    password_violations = []

    min_password = password.get("MinimumPasswordLength", 0)
    symbols = password.get("RequireSymbols", False)
    numbers = password.get("RequireNumbers", False)
    upper_case = password.get("RequireUppercaseCharacters", False)
    lower_case = password.get("RequireLowercaseCharacters", False)
    password_expiration = password.get("MaxPasswordAge")
    pass_reuse_prevention = password.get("PasswordReusePrevention")
    

    if min_password < 14:
        password_violations.append("[MEDIUM] CIS 1.8 Violation: Password policy minimum length is less than 14 characters")
    if symbols == False:
        password_violations.append("[MEDIUM] CIS 1.7 Violation: Password policy does not require at least one symbol")
    if numbers == False:
        password_violations.append("[MEDIUM] CIS 1.6 Violation: Password policy does not require at least one number")
    if upper_case == False:
        password_violations.append("[MEDIUM] CIS 1.5 Violation: Password policy does not require uppercase characters")
    if lower_case == False:
        password_violations.append("[MEDIUM] CIS 1.5 Violation: Password policy does not require lowercase characters")
    

    if password_expiration is None :
        password_violations.append("[MEDIUM] CIS 1.11 Violation: Password expiration policy (MaxPasswordAge) is not set")
    
    elif password_expiration > 90:
        password_violations.append("[MEDIUM] CIS 1.11 Violation: Password expiration exceeds 90 days")


    if pass_reuse_prevention is None:
        password_violations.append ("[MEDIUM] CIS 1.10 Violation: Password reuse prevention policy is not set")   
    elif pass_reuse_prevention < 24:
        password_violations.append("[MEDIUM] CIS 1.10 Violation: Password reuse prevention remembers fewer than 24 previous passwords")

    if password_violations:
        for v in password_violations:
            print(v)

    else:
        print("[COMPLIANT] Account password policy respects all CIS Benchmark standards")
def iam_user_security_audit():
    users = engine.listing_users()


    iam_violations = [] 
    for user in users:

        username = user["UserName"]
        policy_name = engine.fetch_user_policy(username)
        

        for policy in policy_name:
            policy_document = engine.fetch_user_policy_document(username, policy)
            statement = policy_document.get("Statement", [])
            for i in statement:
                if i.get("Effect") == "Allow":
                    if i.get("Action") in ["*", ["*"]] and i.get("Resource") in ["*", ["*"]]:
                        iam_violations.append(f"[HIGH] CIS 1.16/1.22 Violation: User '{username}' has full administrative access (*:*) via policy '{policy}'")
        user_listing_key = engine.listing_access_keys(username) 
        for key in user_listing_key:
            access_key_date = key["CreateDate"]

            if (datetime.now(timezone.utc) - access_key_date).days > 90:
                iam_violations.append(f"[HIGH] CIS 1.14 Violation: Access key for user '{username}' is older than 90 days")
            
    if iam_violations:
        for v in iam_violations:
            print(v)

    else:
        print("[COMPLIANT] IAM policies and key rotation respect CIS Benchmark standards")
def s3_security_audit():
    buckets = engine.listing_buckets()
    s3_violations = []
   
    for bucket in buckets :
        bucket_name = bucket["Name"]
        #p_a_b = public access block
        p_a_b = engine.listing_public_access_block(bucket_name) or {}
        bucket_encryption = engine.fetch_bucket_encryption(bucket_name)

        rules = (bucket_encryption or {}).get("Rules", [])
        
        if not p_a_b.get("BlockPublicAcls") or p_a_b.get("BlockPublicAcls") is False:
            s3_violations.append(f"[HIGH] CIS 2.1.5 Violation: S3 bucket '{bucket_name}' has BlockPublicAcls set to False")
        if not p_a_b.get("IgnorePublicAcls") or p_a_b.get("IgnorePublicAcls") is False:
            s3_violations.append(f"[HIGH] CIS 2.1.5 Violation: S3 bucket '{bucket_name}' has IgnorePublicAcls set to False")
        if not p_a_b.get("BlockPublicPolicy") or p_a_b.get("BlockPublicPolicy") is False:
            s3_violations.append(f"[HIGH] CIS 2.1.5 Violation: S3 bucket '{bucket_name}' has BlockPublicPolicy set to False")
        if not p_a_b.get("RestrictPublicBuckets") or p_a_b.get("RestrictPublicBuckets") is False:
            s3_violations.append (f"[HIGH] CIS 2.1.5 Violation: S3 bucket '{bucket_name}' has RestrictPublicBuckets set to False")   
        if not rules:
            s3_violations.append(f"[HIGH] CIS 2.1.1 Violation: S3 bucket '{bucket_name}' does not have default server-side encryption enabled")
    if s3_violations:
        for v in s3_violations:
            print(v)
    
    else:
        print("[COMPLIANT] S3 bucket security respects CIS Benchmark standards")
def ec2_security_audit():
    
    sgs = engine.describe_security_grps()

    ec2_violations = []
    target = [22, 3389]
    for sg in sgs:
        group_name = sg["GroupName"]
        ip_permissions = sg["IpPermissions"]
        for permission in ip_permissions:
            ip_protocol = permission["IpProtocol"]
            ip_ranges = permission.get("IpRanges", [])
            ipv6_ranges = permission.get("Ipv6Ranges", [])
            if ip_protocol == "-1":
                for i in ip_ranges:
                    if i.get("CidrIp") == "0.0.0.0/0":
                        ec2_violations.append (f"[CRITICAL] CIS 5.2 Violation: Security Group '{group_name}' allows unrestricted All-Traffic ingress (0.0.0.0/0)")  
                    for j in ipv6_ranges:
                        if j.get("CidrIpv6") == "::/0":
                            ec2_violations.append (f"[CRITICAL] CIS 5.2 Violation: Security Group '{group_name}' allows unrestricted All-Traffic ingress (::/0)")
                    else:
                        from_port = permission.get("FromPort" , None)
                        to_port = permission.get("ToPort" , None)

                        if from_port is not None and to_port is not None:
                             p_range = range(from_port, to_port + 1)
                             for i in ip_ranges:
                                for port in target:
                                    if port in p_range and i.get("CidrIp") == "0.0.0.0/0" :
                                        ec2_violations.append(f"[HIGH] {group_name}: Port {port} publicly exposed to 0.0.0.0/0")

            
                    for j in ipv6_ranges:
                        for port in target:
                            if port in p_range and j.get("CidrIpv6") == "::/0" :
                                ec2_violations.append(f"[HIGH] {group_name}: Port {port} publicly exposed to ::/0")

    if ec2_violations:
        for v in ec2_violations:
            print(v)
    else:
        print("[COMPLIANT] ec2 security Groups respect CIS Benchmark standards")


if __name__ == "__main__":
    password_policy_audit()
    iam_user_security_audit()
    s3_security_audit()
    ec2_security_audit()

