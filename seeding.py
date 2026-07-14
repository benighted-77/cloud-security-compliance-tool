import boto3
from botocore.exceptions import ClientError

def vulnerable_env():
    print("[seeding] POPULATING FLOCI SANBOX WITH VULNERABILITIES...")

    s3_client = boto3.client(
        "s3",
        region_name = "us-east-1",
        endpoint_url = "http://localhost:4566",
        aws_access_key_id = "000000000000",
        aws_secret_access_key = "000000000000"
    )
    iam_client = boto3.client(
        "iam",
        region_name = "us-east-1",
        endpoint_url = "http://localhost:4566",
        aws_access_key_id = "000000000000",
        aws_secret_access_key = "00000000000"
    )
    try:
        iam_client.update_account_password_policy(
            MinimumPasswordLength = 6,
            RequireSymbols = False,
            RequireNumbers = False,
            RequireUppercaseCharacters= False,
            RequireLowercaseCharacters = False

        )
    except ClientError as e :
        if "UnsupportedOperation" in str(e):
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


    buckets = ["bucket-1","bucket-2","bucket-3"]
    for bucket in buckets:
        try:
            s3_client.create_bucket(Bucket = bucket)
        except Exception as e:
            if "AlreadyExists" in str(e) or "AlreadyOwnedByYou" in str(e):
                print(f"this {bucket} already exists , skipping ")
            else:
                raise e 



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

if __name__ == "__main__" :
    vulnerable_env()
      
