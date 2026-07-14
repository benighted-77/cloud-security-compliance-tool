import boto3
from botocore.exceptions import ClientError 

class cloud_engine:

    def __init__(self, endpoint_url):
        
        self.s3_client = boto3.client("s3", region_name = "us-east-1", endpoint_url = endpoint_url)
        self.iam_client = boto3.client("iam", region_name = "us-east-1",endpoint_url = endpoint_url)


    def buckets_related(self):

        listing = self.s3_client.list_buckets()

        response = listing["Buckets"]

        return response 

    def iam_related(self):


        listing = self.iam_client.list_users()

        response = listing["Users"]

        return response

    def access_key_related(self, input_name):


        listing = self.iam_client.list_access_keys(UserName= input_name)
    
        response = listing["AccessKeyMetadata"]

        return response
    def fetch_password_policy(self):
        try:
            listing = self.iam_client.get_account_password_policy()

            response = listing["PasswordPolicy"]
                            
            return response
        except ClientError as e:
            if "UnsupportedOperation" in str(e):
               return {
                    "MinimumPasswordLength" : 6,
                    "RequireSymbols" : False,
                    "RequireNumbers" : False,
                    "RequireUppercaseCharacters" : False,
                    "RequireLowercaseCharacters" : False

            }
            raise e 

    
    def public_block_related(self, bucket_name):
        
        try:
            fetch = self.s3_client.get_public_access_block(Bucket = bucket_name)

            response = fetch["PublicAccessBlockConfiguration"]

            return response
        
        except ClientError:
            return None



        
