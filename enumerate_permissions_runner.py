import boto3
import os
import toml
from simulator import load_attack_paths

# Load all unique IAM permissions required by attack paths from TOML files
def load_required_permissions(directory_path: str):
    all_permissions = set()
    for filename in os.listdir(directory_path):
        if filename.endswith(".toml"):
            with open(os.path.join(directory_path, filename)) as f:
                data = toml.load(f)
                perms = data.get("required_permissions", [])
                all_permissions.update(perms)
    print(f"\n✅ Loaded {len(all_permissions)} unique permissions\n")
    return sorted(all_permissions)

# Actively test which permissions are allowed by calling real AWS API operations
def run_active_permission_check(access_key, secret_key, session_token, region):
    permissions = load_required_permissions("attack_paths")

    # Initialize boto3 session and clients
    session = boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        aws_session_token=session_token,
        region_name=region,
    )

    sts = session.client("sts")
    identity = sts.get_caller_identity()
    print(f"🔐 Using identity: {identity['Arn']}")
    print(f"🌍 Using region: {region}\n")

    clients = {
        "secretsmanager": session.client("secretsmanager"),
        "glue": session.client("glue"),
        "ecr": session.client("ecr"),
        "cognito-idp": session.client("cognito-idp"),
        "s3": session.client("s3"),
        "sagemaker": session.client("sagemaker"),
        "iam": session.client("iam"),
    }

    results = []
    skipped_permissions = []
    skipped_messages = {}

    for action in permissions:
        print(f"🔍 Checking: {action}")
        service, operation = action.split(":", 1)
        client = clients.get(service)
        allowed = False

        try:
            if action == "secretsmanager:ListSecrets":
                client.list_secrets(MaxResults=1)
                allowed = True

            elif action == "secretsmanager:GetSecretValue":
                secrets = client.list_secrets(MaxResults=10)["SecretList"]
                for s in secrets:
                    try:
                        tags = client.list_tags_for_resource(SecretId=s["ARN"]).get("Tags", [])
                    except Exception:
                        tags = []
                    tag_dict = {t["Key"]: t["Value"] for t in tags}
                    if (
                        "SageMaker" in s["Name"] or
                        "AmazonSageMaker" in s["Name"] or
                        tag_dict.get("SageMaker") == "true"
                    ):
                        try:
                            client.get_secret_value(SecretId=s["ARN"])
                            allowed = True
                            break
                        except client.exceptions.ClientError:
                            continue

            elif action == "glue:GetDatabases":
                client.get_databases(MaxResults=1)
                allowed = True

            elif action == "glue:GetTables":
                dbs = client.get_databases(MaxResults=1)["DatabaseList"]
                if dbs:
                    client.get_tables(DatabaseName=dbs[0]["Name"], MaxResults=1)
                allowed = True

            elif action == "glue:GetTable":
                try:
                    client.get_table(DatabaseName="default", Name="nonexistent")
                except client.exceptions.EntityNotFoundException:
                    allowed = True

            elif action == "ecr:DescribeRepositories":
                client.describe_repositories(maxResults=1)
                allowed = True

            elif action == "ecr:DescribeImages":
                repos = client.describe_repositories(maxResults=1)["repositories"]
                if repos:
                    client.describe_images(repositoryName=repos[0]["repositoryName"], maxResults=1)
                allowed = True

            elif action == "ecr:GetAuthorizationToken":
                client.get_authorization_token()
                allowed = True

            elif action == "iam:GetUser":
                client.get_user()
                allowed = True

            else:
                skipped_permissions.append(action)
                skipped_messages[action] = "not implemented (write action)"
                print(f"⚠️  Skipped {action} — {skipped_messages[action]}")
                continue

        except Exception as e:
            print(f"❌ {action} failed: {e}")

        results.append({
            "action": action,
            "allowed": allowed
        })

    return results, skipped_permissions, skipped_messages

def run_permission_enumeration():
    access_key = os.environ.get("AWS_ACCESS_KEY_ID")
    secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY")
    session_token = os.environ.get("AWS_SESSION_TOKEN")
    region = os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"

    if not access_key or not secret_key:
        print("❌ Missing AWS credentials in environment")
        exit(1)

    results, skipped, skipped_messages = run_active_permission_check(
        access_key=access_key,
        secret_key=secret_key,
        session_token=session_token,
        region=region,
    )

    print("\n🔍 Permissions Check:\n")
    allowed = 0
    denied = 0

    for r in results:
        if r["allowed"]:
            print(f"✅ {r['action']}")
            allowed += 1
        else:
            print(f"❌ {r['action']} — Access Denied")
            denied += 1

    for perm in skipped:
        print(f"⚠️  Skipped {perm} — {skipped_messages[perm]}")

    print(f"\n📊 Summary:")
    print(f"  ✅ Allowed: {allowed}")
    print(f"  ❌ Denied: {denied}")
    print(f"  ⚠️ Skipped: {len(skipped)}")

    allowed_actions = {r["action"] for r in results if r["allowed"]}
    denied_actions = {r["action"] for r in results if not r["allowed"]}
    skipped_actions = set(skipped)

    possible_paths = []
    for path in load_attack_paths("attack_paths"):
        required = set(path.get("required_permissions", []))
        denied = required & denied_actions
        if denied:
            continue
        possible_paths.append({
            "id": path["id"],
        })

    if possible_paths:
        print("\n🚀 Potentially Possible Attack Paths:\n")
        for p in possible_paths:
            print(f"✔️ {p['id']}")
    else:
        print("\n🚫 No attack paths are fully satisfiable with current permissions.")

if __name__ == "__main__":
    run_permission_enumeration()
