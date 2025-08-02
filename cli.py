import typer
from sagestrike.enumerate_permissions import run_active_permission_check

app = typer.Typer()

@app.command()
def evaluate(
    access_key: str = typer.Option(..., help="AWS access key ID"),
    secret_key: str = typer.Option(..., help="AWS secret access key"),
    session_token: str = typer.Option(None, help="Session token (if using STS)"),
    region: str = typer.Option("us-east-1", help="AWS region"),
):
    results = run_active_permission_check(access_key, secret_key, session_token, region)

    print("\n🔍 Permissions Check:\n")
    for r in results:
        if r["allowed"]:
            print(f"✅ {r['action']}")
        else:
            print(f"❌ {r['action']} — Access Denied")

def main():
    return app
