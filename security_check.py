import boto3
import aws_engine

engine = aws_engine.cloud_engine("http://localhost:4566")

def password_policy():
    response = engine.fetch_password_policy()

    return response

password_policy()

