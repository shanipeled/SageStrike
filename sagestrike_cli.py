#!/usr/bin/env python3

import argparse
import os
from enumerate_permissions_runner import run_permission_enumeration
from exploits.enumerate_secrets import (
    list_all_secrets_and_mark_accessible,
    get_secret_value,
    get_secrets_from_file
)
from exploits.create_cognito_user import create_cognito_user
from exploits.ecr_sagemaker_backdoor import run_ecr_backdoor
from exploits.enumerate_cognito_groups import enumerate_cognito_groups

def main():
    parser = argparse.ArgumentParser(description="SageStrike CLI")
    subparsers = parser.add_subparsers(dest='command', required=True)

    subparsers.add_parser('enum-permissions', help='Enumerate permissions for current IAM role')
    subparsers.add_parser('list-secrets', help='List available secrets in Secrets Manager')

    get_parser = subparsers.add_parser('get-secret', help='Retrieve secret(s) from Secrets Manager')
    get_parser.add_argument('secret_input', help='Secret name or path to a file with secret names')

    cognito_parser = subparsers.add_parser('create-cognito-user', help='Create a new Cognito user and add them to a group')
    cognito_parser.add_argument('--user-pool-id', required=True, help='The Cognito User Pool ID')
    cognito_parser.add_argument('--username', required=True, help='The new user\'s username')
    cognito_parser.add_argument('--email', required=True, help='The user\'s email address')
    cognito_parser.add_argument('--group-name', required=True, help='The Cognito group to add the user to')
    cognito_parser.add_argument('--password', required=True, help='Password to authenticate the created user')
    cognito_parser.add_argument('--region', default='us-east-1', help='AWS region (default: us-east-1)')

    ecr_parser = subparsers.add_parser("ecr-sagemaker-backdoor", help="Create endpoint using existing SageMaker model")
    ecr_parser.add_argument("--model-name", required=True, help="Name of existing SageMaker model")
    ecr_parser.add_argument("--endpoint-name", required=True, help="Name of endpoint to create")

    subparsers.add_parser('enum-cognito-groups', help='List all Cognito groups with pool ID, description, and role ARN')

    args = parser.parse_args()

    if args.command == 'enum-permissions':
        run_permission_enumeration()

    elif args.command == 'list-secrets':
        list_all_secrets_and_mark_accessible()

    elif args.command == 'get-secret':
        if os.path.isfile(args.secret_input):
            get_secrets_from_file(args.secret_input)
        else:
            get_secret_value(args.secret_input)

    elif args.command == 'create-cognito-user':
        create_cognito_user(
            user_pool_id=args.user_pool_id,
            username=args.username,
            email=args.email,
            group_name=args.group_name,
            password=args.password,
            region=args.region
        )

    elif args.command == 'ecr-sagemaker-backdoor':
        run_ecr_backdoor(
            model_name=args.model_name,
            endpoint_name=args.endpoint_name
        )

    elif args.command == 'enum-cognito-groups':
        enumerate_cognito_groups()

    else:
        parser.print_help()

if __name__ == "__main__":
    main()
