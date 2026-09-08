import boto3
from botocore.exceptions import ClientError , NoCredentialsError 

FLOCI_CONFIG = {
    "region_name": "us-east-1",
    "endpoint_url": "http://localhost:4566",
    "aws_access_key_id": "000000000000",
    "aws_secret_access_key": "000000000000"

}

PASSWORD_POLICY = {
    "MinimumPasswordLength" : 6,
    "RequireSymbols" : False,
    "RequireNumbers" : False,
    "RequireUppercaseCharacters" : False,
    "RequireLowercaseCharacters" : False,
    "AllowUsersToChangePassword" : True,
    "MaxPasswordAge" : 240,
    "PasswordReusePrevention" : 40,
    "HardExpiry" : False

}

def vulnerable_env():
    print("[seeding] POPULATING FLOCI SANBOX WITH VULNERABILITIES...")

    ec2_client = boto3.client("ec2", **FLOCI_CONFIG)

    s3_client = boto3.client("s3",**FLOCI_CONFIG)

    iam_client = boto3.client("iam",**FLOCI_CONFIG)
    try:
        iam_client.update_account_password_policy(
           **PASSWORD_POLICY

        )
    except (ClientError, NoCredentialsError) as e :
        if "UnsupportedOperation" in str(e) or isinstance(e , NoCredentialsError):
            print("SKIPPING LIVE PASSWORD POLICY CONFIGURATION (Sandbox Limitations)")
        else:
            raise e 
            
    users = ["Mouad", "Anas","Smail"]

    for user in users:
        try:
            iam_client.create_user(UserName = user)
            if user != "Smail":
                iam_client.create_access_key(UserName = user)
        except Exception as e:
            if "EntityAlreadyExists" in str(e):
                print(f"this {user} alredy exists , skipping")
            else:
                raise e


    buckets = ["bucket-1","bucket-2","bucket-3", "bucket-4"]
    for bucket in buckets:
        try:
            s3_client.create_bucket(Bucket = bucket)
        except Exception as e:
            if "AlreadyExists" in str(e) or "AlreadyOwnedByYou" in str(e):
                print(f"this {bucket} already exists , skipping ")
            else:
                raise e 


    s3_client.put_public_access_block(
        Bucket = "bucket-4",
        PublicAccessBlockConfiguration = {
            'BlockPublicAcls' : True,
            'IgnorePublicAcls' : True,
            'BlockPublicPolicy' : True,
            'RestrictPublicBuckets' : True
        }
    ) 

    s3_client.put_public_access_block(
        Bucket = "bucket-1",
        PublicAccessBlockConfiguration = {
            'BlockPublicAcls': False,
            'IgnorePublicAcls' : False,
            'BlockPublicPolicy' : True,
            'RestrictPublicBuckets' : False
        }
    )


    s3_client.put_public_access_block(
        Bucket = "bucket-2",
        PublicAccessBlockConfiguration = {
            'BlockPublicAcls': False,
            'IgnorePublicAcls' : False,
            'BlockPublicPolicy' : True,
            'RestrictPublicBuckets' : False
        }
    )

    s3_client.put_public_access_block(
        Bucket = "bucket-3",
        PublicAccessBlockConfiguration = {
            'BlockPublicAcls': False,
            'IgnorePublicAcls' : False,
            'BlockPublicPolicy' : True,
            'RestrictPublicBuckets' : False
        }
    ) 
    s3_client.put_bucket_encryption(
        Bucket = "bucket-3",
        ServerSideEncryptionConfiguration = {
            'Rules': [
                {
                    'ApplyServerSideEncryptionByDefault' : {
                        'SSEAlgorithm': "AES256"
                    },
                    'BucketKeyEnabled': True
                }
            ]
        }
    ) 
    
    api_call_ec2 = ec2_client.describe_vpcs()

    vpc_id = api_call_ec2["Vpcs"][0]["VpcId"]

    try:
        response = ec2_client.create_security_group(
            GroupName = "SG-1",
            Description = "security group 1",
            VpcId = vpc_id
        )
        
        sg_id = response["GroupId"]

        ec2_client.authorize_security_group_ingress(
        GroupId = sg_id,
        IpPermissions = [
        {
            "IpProtocol" : "tcp",
            "FromPort" : 22,
            "ToPort" : 22,
            "IpRanges":[
            { "CidrIp": "0.0.0.0/0", "Description": "unrestricted SSH"}
            ]

            
        
        }
        ]
    )
    except Exception as e:
            if "InvalidGroup.Duplicate" in str(e):
                print("this security group already exists")
            else:
                raise e

             
    
    
            

if __name__ == "__main__" :
    vulnerable_env()
      
