"""Create the first administrator interactively; keep access to this script restricted."""
import getpass
import os

from app import SafeVault, VaultError


def main():
    if not os.environ.get("SAFEVAULT_SECRET"):
        raise SystemExit("Set SAFEVAULT_SECRET before running this setup script.")
    vault = SafeVault(os.environ.get("SAFEVAULT_DB", "safevault.db"))
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip()
    password = getpass.getpass("Admin password (12+ characters): ")
    try:
        user = vault.create_user(username, email, password, role="admin")
    except VaultError as exc:
        raise SystemExit(exc.message)
    print(f"Created administrator account: {user['username']}")


if __name__ == "__main__":
    main()

