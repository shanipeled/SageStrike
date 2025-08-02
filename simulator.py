import boto3
import toml
import os

def load_attack_paths(directory_path: str):
    attack_paths = []
    for filename in os.listdir(directory_path):
        if filename.endswith(".toml"):
            full_path = os.path.join(directory_path, filename)
            with open(full_path) as f:
                data = toml.load(f)
                if isinstance(data, dict):
                    attack_paths.append(data)
    return attack_paths

def simulate_all_attack_paths(access_key, secret_key, session_token, region):
    attack_paths = load_attack_paths("sagestrike/attack_paths")

    session = boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        aws_session_token=session_token,
        region_name=region,
    )
    iam = session.client("iam")
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    arn = identity["Arn"]

    results = []
    for path in attack_paths:
        perms = path.get("required_permissions", [])
        print(f"🔍 Simulating: {path['id']} with {len(perms)} permissions")

        try:
            response = iam.simulate_principal_policy(
                PolicySourceArn=arn,
                ActionNames=perms,
            )
            missing = [
                r["EvalActionName"]
                for r in response["EvaluationResults"]
                if r["EvalDecision"] != "allowed"
            ]
            status = "possible" if not missing else "not_possible"
        except Exception as e:
            print(f"⚠️  Failed to simulate {path['id']}: {e}")
            status = "error"
            missing = ["simulation_failed"]

        results.append({
            "id": path["id"],
            "description": path.get("description", ""),
            "status": status,
            "missing_permissions": missing
        })

    return results
