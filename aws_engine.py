import boto3
from botocore.exceptions import ClientError, NoCredentialsError 

FLOCI_CONFIG = {
    "region_name": "us-east-1",
    "endpoint_url": "http://localhost:4566",
    "aws_access_key_id": "000000000000",
    "aws_secret_access_key": "000000000000"

}

class cloud_engine:

    def __init__(self):
        
        self.s3_client = boto3.client("s3", **FLOCI_CONFIG) 
        self.iam_client = boto3.client("iam", **FLOCI_CONFIG)
        self.ec2_client = boto3.client("ec2", **FLOCI_CONFIG)

    def listing_buckets(self):

        listing = self.s3_client.list_buckets()

        response = listing.get("Buckets", [])

        return response 

    def listing_users(self):

        listing = self.iam_client.list_users()

        response = listing.get("Users", [])

        return response

    def listing_access_keys(self, input_name):

        listing = self.iam_client.list_access_keys(UserName= input_name)
    
        response = listing.get("AccessKeyMetadata", [])

        return response

    def fetch_password_policy(self):
        try:
            listing = self.iam_client.get_account_password_policy()
 
            response = listing.get("PasswordPolicy", {})
                            
            return response
        except Exception as e:
            if "UnsupportedOperation" in str(e) or "NoSuchEntity" in str(e) or isinstance(e, NoCredentialsError):
               return {
                    "MinimumPasswordLength" : 6,
                    "RequireSymbols" : False,
                    "RequireNumbers" : False,
                    "RequireUppercaseCharacters" : False,
                    "RequireLowercaseCharacters" : False,
                    "AllowUsersToChangePassword" : True,
                    "ExpirePasswords" : True,
                    "MaxPasswordAge" : 240,
                    "PasswordReusePrevention" : 40,
                    "HardExpiry" : False
            }
            else: 
                 raise e 

    
    def listing_public_access_block(self, bucket_name):
        
        try:
            fetch = self.s3_client.get_public_access_block(Bucket = bucket_name)

            response = fetch["PublicAccessBlockConfiguration"]

            return response
        
        except ClientError:
            return None
    
    
    def fetch_bucket_encryption(self, bucket_name):

        try:
            fetch = self.s3_client.get_bucket_encryption(Bucket = bucket_name)

            response = fetch["ServerSideEncryptionConfiguration"]

            return response

        except ClientError as e:
            if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                print(f"{e}, encryption have never been set on {bucket_name} ")

                return None
            else:
                raise e 


    def listing_vpcs(self):
        
        fetch = self.ec2_client.describe_vpcs()
        
        return fetch.get("Vpcs",[])
        
    def describe_security_grps(self):
        fetch = self.ec2_client.describe_security_groups()
        
        response = fetch.get("SecurityGroups", [])

        return response

    def fetch_user_policy(self, input_name):
        fetch = self.iam_client.list_user_policies(UserName = input_name)

        response = fetch.get("PolicyNames", [])

        return response

    def fetch_user_policy_document(self, input_name, policy_name):
        fetch = self.iam_client.get_user_policy(UserName = input_name, PolicyName = policy_name)

        response = fetch.get("PolicyDocument", {})

        return response
