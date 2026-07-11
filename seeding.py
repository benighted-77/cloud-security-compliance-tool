import boto3

def vulnerable_env():
    print("[seeding] POPULATING FLOCI SANBOX WITH VULNERABILITIES...")

    s3_client = boto3.client(
        "s3",
        region_name = "us-east-1",
        endpoint_url = "http://localhost:4566",
        aws_access_key_id = "test",
        aws_secret_access_key = "test"
    )
    iam_client = boto3.client(
        "iam",
        region_name = "us-east-1",
        endpoint_url = "http://localhost:4566",
        aws_access_key_id = "test",
        aws_secret_access_key = "test"
    )
    iam_client.update_account_password_policy(
        MinimumPasswordLength = 6,
        RequireSymbols = False,
        RequireNumbers = False,
        RequireUppercaseCharacters= False,
        RequireLowercaseCharacters = False

    )

    users = ["Mouad", "Anas","Smail"]

    for user in users:
        iam_client.create_user(UserName = user)
        if user != "Smail":
            iam_client.create_access_key(UserName = user)

    s3_client.create_bucket(Bucket = "bucket-1")
    s3_client.create_bucket(Bucket = "bucket-2")
    s3_client.create_bucket(Bucket = "bucket-3")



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
      
