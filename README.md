# 🧠 SageStrike

**SageStrike** is an offensive security tool for evaluating **AWS SageMaker** IAM roles. It identifies exploitable attack paths and provides post-exploitation tooling for real-world cloud scenarios.

📖 **Full PoCs and technical deep dive available here:**  
👉 [Understanding Threat Vectors in Using Amazon SageMaker AI (SentinelOne Blog)](https://www.sentinelone.com/blog/understanding-threat-vectors-in-using-amazon-sagemaker-ai/)

---

## 🔑 Credential Extraction from SageMaker

To use SageStrike, you need to extract temporary AWS credentials from within a SageMaker notebook that you control. Run the following command inside the notebook:

```bash
curl 169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
```

This will return temporary credentials in JSON format, including:

- `AccessKeyId`
- `SecretAccessKey`
- `Token`

Set the following environment variables using the extracted values:

```bash
export AWS_ACCESS_KEY_ID=<AccessKeyId>
export AWS_SECRET_ACCESS_KEY=<SecretAccessKey>
export AWS_SESSION_TOKEN=<Token>
```

Once set, you can run SageStrike commands from your local terminal using those credentials.

---

## ✨ Features

- 🔍 Permission enumeration using the current IAM role
- 🔓 Secrets Manager inspection and value retrieval
- 👥 Cognito group enumeration and user creation
- 🐍 ECR backdoor via SageMaker endpoint deployment
- 🧩 CLI-driven interface for fast and flexible usage

---

## 🚀 Usage

```bash
python3 sagestrike_cli.py <command> [options]
```

### 🔧 Commands

| Command                     | Description |
|----------------------------|-------------|
| `enum-permissions`         | Enumerate current IAM role permissions |
| `list-secrets`             | List available secrets and flag SageMaker-readable ones |
| `get-secret` (name or file) | Retrieve secret value by name or from a file |
| `create-cognito-user`      | Create a new Cognito user and assign to a group |
| `ecr-sagemaker-backdoor`   | Deploy a SageMaker endpoint using an existing ECR model |
| `enum-cognito-groups`      | List all Cognito groups by user pool with descriptions and role ARNs |

---

## 🧰 Requirements

Install required dependencies:

```bash
pip install -r requirements.txt
```

---

## 🛡️ Disclaimer

This tool is provided for **educational and research purposes only**. Use responsibly and only in environments you own or are authorized to test.
