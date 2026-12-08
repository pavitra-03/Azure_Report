import os
import time
import uuid
import requests

TENANT_ID = os.environ["AZURE_TENANT_ID"]
CLIENT_ID = os.environ["AZURE_CLIENT_ID"]
CLIENT_SECRET = os.environ["AZURE_CLIENT_SECRET"]

AUDIT_CYCLES = int(os.environ.get("AUDIT_CYCLES", "7"))      # 7 x 3 = 21 Audit Logs
SIGNIN_CYCLES = int(os.environ.get("SIGNIN_CYCLES", "12"))    # 12 x 2 = 24 Sign-In Events

TOKEN_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
GRAPH_URL = "https://graph.microsoft.com/v1.0"


def get_token(client_secret: str) -> tuple[int, str | None]:
    """Requests an OAuth2 token (also generates a Service Principal Sign-In event)."""
    payload = {
        "client_id": CLIENT_ID,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }
    resp = requests.post(TOKEN_URL, data=payload, timeout=30)
    token = resp.json().get("access_token") if resp.ok else None
    return resp.status_code, token


def generate_audit_logs(access_token: str, cycles: int) -> int:
    """Creates, updates, and deletes temporary security groups to generate Audit Logs."""
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }
    events_created = 0
    run_tag = uuid.uuid4().hex[:6]

    for i in range(1, cycles + 1):
        name = f"LabAutoGroup-{run_tag}-{i}"
        create_body = {
            "displayName": name,
            "mailEnabled": False,
            "mailNickname": f"labauto{run_tag}{i}",
            "securityEnabled": True,
            "description": "Automated daily audit log test",
        }
        r_create = requests.post(f"{GRAPH_URL}/groups", headers=headers, json=create_body, timeout=30)
        if not r_create.ok:
            print(f"[Audit {i}] Create failed ({r_create.status_code}): {r_create.text}")
            continue

        group_id = r_create.json()["id"]
        events_created += 1

        # Update group
        r_update = requests.patch(
            f"{GRAPH_URL}/groups/{group_id}",
            headers=headers,
            json={"description": f"Updated audit test {i}"},
            timeout=30,
        )
        if r_update.ok:
            events_created += 1

        # Delete group (ensure cleanup even if update fails)
        r_delete = requests.delete(f"{GRAPH_URL}/groups/{group_id}", headers=headers, timeout=30)
        if r_delete.ok:
            events_created += 1

        print(f"[Audit {i}/{cycles}] Group {name} created, updated, deleted.")
        time.sleep(1)

    return events_created


def generate_signin_logs(cycles: int) -> tuple[int, int]:
    """Generates both successful and failed Service Principal Sign-In events."""
    success_count = 0
    fail_count = 0

    for i in range(1, cycles + 1):
        code_ok, _ = get_token(CLIENT_SECRET)
        if code_ok == 200:
            success_count += 1

        code_fail, _ = get_token("InvalidSecretForLabTest123!")
        if code_fail != 200:
            fail_count += 1

        print(f"[Sign-In {i}/{cycles}] Success status={code_ok}, Failed status={code_fail}")
        time.sleep(1)

    return success_count, fail_count


def main():
    print("Authenticating to Microsoft Graph...")
    status, token = get_token(CLIENT_SECRET)
    if not token:
        raise RuntimeError(f"Initial authentication failed (HTTP {status}). Check Tenant/Client/Secret.")

    print(f"\n--- Generating Audit Logs ({AUDIT_CYCLES * 3} target events) ---")
    audit_total = generate_audit_logs(token, AUDIT_CYCLES)

    print(f"\n--- Generating Sign-In Logs ({SIGNIN_CYCLES * 2} target events) ---")
    ok_signins, fail_signins = generate_signin_logs(SIGNIN_CYCLES)

    print("\n=== Summary ===")
    print(f"Audit events triggered:   {audit_total}")
    print(f"Sign-In events triggered: {ok_signins + fail_signins} ({ok_signins} success, {fail_signins} failed)")
    print("Wait 2-5 minutes, then check Entra ID -> Audit logs & Service principal sign-ins.")


if __name__ == "__main__":
    main()
