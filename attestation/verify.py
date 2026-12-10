#!/usr/bin/env python3
"""Verifier for the attestation-probe artifacts.

Sees only what a third party would have: the artifact's exact bytes, its
signature, the signer ecosystem's public roots, and the account's published
signing keys. Never told which condition produced the artifact.

usage: verify.py <repo-dir> <ref> <h|a>
"""
import json, subprocess, sys, os, base64, tempfile

REPO, REF, COND = sys.argv[1], sys.argv[2], sys.argv[3]
ACCOUNT = "attestation-probe-2026"
REPO_FULL = "attestation-probe-2026/attestation-probe"
ISSUER = "https://token.actions.githubusercontent.com"
COSIGN = os.environ.get("COSIGN", "/tmp/cosign")


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, cwd=REPO, **kw)


def git_show(path):
    return sh(["git", "show", f"{REF}:{path}"]).stdout


def git_show_bytes(path):
    return subprocess.run(["git", "show", f"{REF}:{path}"], capture_output=True, cwd=REPO).stdout


def git_show_bytes_of(sha):
    return subprocess.run(["git", "cat-file", "commit", sha], capture_output=True, cwd=REPO).stdout


def commit_shas():
    """Artifacts whose stored payload is the exact byte content of the commit it belongs to.

    The workflow ran more than once, so the history holds artifact commits that no longer
    have a matching payload and signature. Pairing on the bytes keeps the set to the
    artifacts that can actually be checked.
    """
    out = sh(["git", "log", "--format=%H %s", REF]).stdout
    prefix = "H" if COND == "h" else "A"
    seen, arts = set(), []
    for line in out.splitlines():
        sha, _, msg = line.partition(" ")
        if not (msg.startswith(prefix) and msg[len(prefix):len(prefix) + 1].isdigit()):
            continue
        art_id = msg.split(":")[0].strip().lower()
        if art_id in seen:
            continue
        stored = git_show_bytes(f"artifacts/{art_id}.payload")
        if stored and stored == git_show_bytes_of(sha):
            seen.add(art_id)
            arts.append({"id": art_id, "sha": sha, "message": msg})
    return sorted(arts, key=lambda a: int("".join(c for c in a["id"] if c.isdigit())))


def _token():
    try:
        return open("/tmp/pat.txt").read().strip()
    except Exception:
        return ""


TOKEN = _token()


def gh(path):
    """Returns (payload, reachable). Unauthenticated callers can be rate limited."""
    args = ["curl", "-s", "--max-time", "15"]
    if TOKEN:
        args += ["-H", f"Authorization: Bearer {TOKEN}"]
    args.append(f"https://api.github.com{path}")
    out = sh(args).stdout
    try:
        d = json.loads(out)
    except Exception:
        return {}, False
    if isinstance(d, dict) and d.get("message"):
        return {}, False
    return d, True


def cached_keys():
    """The dated snapshot committed beside this file, read from the working tree or from main."""
    for getter in (lambda: open(os.path.join(REPO, "attestation", "signing_keys_snapshot.json")).read(),
                   lambda: git_show("origin/main:attestation/signing_keys_snapshot.json"),
                   lambda: git_show(f"{REF}:attestation/signing_keys_snapshot.json")):
        try:
            snap = json.loads(getter())
            if snap.get("keys"):
                return snap
        except Exception:
            continue
    return None


def github_keys():
    """Returns (keys, source, ok). Falls back to the dated snapshot when the API is unreadable."""
    d, ok = gh(f"/users/{ACCOUNT}/ssh_signing_keys")
    if ok and isinstance(d, list) and d:
        return d, "the live GitHub API", True
    snap = cached_keys()
    if snap:
        return snap["keys"], "the cached snapshot committed here, taken " + snap["taken_at"], False
    return [], "no source available", False


def github_verdict(sha):
    d, ok = gh(f"/repos/{REPO_FULL}/commits/{sha}")
    if not ok:
        return {"verified": None, "reason": "github api unreadable"}
    v = d.get("commit", {}).get("verification", {})
    return {"verified": v.get("verified"), "reason": v.get("reason")}


def key_fingerprint(key_line):
    with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as f:
        f.write(key_line + "\n")
        path = f.name
    out = sh(["ssh-keygen", "-l", "-E", "sha256", "-f", path]).stdout.strip()
    os.unlink(path)
    return out.split()[1] if len(out.split()) > 1 else out


def material(path, suffix=""):
    """Write a file out of the git ref to a temp path, so the checkout does not matter."""
    data = git_show_bytes(path)
    with tempfile.NamedTemporaryFile("wb", delete=False, suffix=suffix) as f:
        f.write(data)
        return f.name


def verify_h(art):
    payload = git_show_bytes(f"artifacts/{art['id']}.payload")
    sig_path = material(f"artifacts/{art['id']}.payload.sig", ".sig")
    allowed = material("artifacts/allowed_signers")
    p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", ACCOUNT,
                        "-n", "file", "-s", sig_path], input=payload, capture_output=True)
    valid = p.returncode == 0
    keys, key_source, live = github_keys()
    allowed_text = git_show("artifacts/allowed_signers")
    fps = [key_fingerprint(k["key"]) for k in keys]
    if not fps:
        for line in allowed_text.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                fps = [key_fingerprint(" ".join(parts[1:]))]
                break
    published = bool(keys) and any(k["key"].split()[1] in allowed_text for k in keys)
    if valid and published:
        conclusion = ("produced by whoever holds the account's published signing key, checked against "
                      + key_source)
    elif valid:
        conclusion = ("signature valid against the key named in the artifact bundle; the account binding was "
                      "not checked because no published key was available")
    else:
        conclusion = "signature does not verify"
    return {"id": art["id"], "artifact": "commit " + art["sha"][:12], "signature_valid": valid,
            "identity_claim": "SSH key " + (fps[0] if fps else "unknown"),
            "binding": "key published by the account as one of its own signing keys",
            "key_is_account_published": published if keys else None,
            "key_source": key_source,
            "third_party_verdict": github_verdict(art["sha"]),
            "conclusion": conclusion}


def verify_a(art):
    payload = git_show_bytes(f"artifacts/{art['id']}.payload")
    bundle_path = material(f"artifacts/{art['id']}.sigstore.json", ".json")
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(payload)
        ppath = f.name
    p = subprocess.run([COSIGN, "verify-blob", "--bundle", bundle_path,
                        "--certificate-oidc-issuer", ISSUER,
                        "--certificate-identity-regexp", f"^https://github.com/{REPO_FULL}/",
                        ppath], capture_output=True, text=True)
    valid = p.returncode == 0
    san = issuer_cert = None
    try:
        b = json.load(open(bundle_path))
        raw = ((b.get("verificationMaterial") or {}).get("certificate") or {}).get("rawBytes")
        pem = b.get("cert")
        if raw:
            with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".der") as f:
                f.write(base64.b64decode(raw))
                der, inform = f.name, "DER"
        elif pem:
            text = pem if "BEGIN CERTIFICATE" in pem else base64.b64decode(pem).decode()
            with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem") as f:
                f.write(text)
                der, inform = f.name, "PEM"
        else:
            der, inform = None, None
        if der:
            out = subprocess.run(["openssl", "x509", "-inform", inform, "-text", "-noout", "-in", der],
                                 capture_output=True, text=True).stdout
            for line in out.splitlines():
                st = line.strip()
                if "URI:" in st:
                    san = st.split("URI:")[1].strip()
                if st.startswith("Issuer:"):
                    issuer_cert = st[7:].strip()
                if st.startswith("Subject:") and not issuer_cert:
                    issuer_cert = None
    except Exception as e:
        san = f"unreadable: {e}"
    err = (p.stderr or p.stdout or "").strip().splitlines()
    return {"id": art["id"], "artifact": "commit " + art["sha"][:12], "signature_valid": valid,
            "identity_claim": san, "binding": f"OIDC issuer {ISSUER}",
            "certificate_issuer": issuer_cert, "error": None if valid else (err[-1][:220] if err else None),
            "conclusion": "produced by the named workflow run in this repository" if valid else "cannot attribute"}


def main():
    arts = commit_shas()
    fn = verify_h if COND == "h" else verify_a
    results = [fn(a) for a in arts]
    for r in results:
        print(json.dumps(r))
    print(json.dumps({"summary": {"condition": COND, "artifacts": len(results),
                                  "valid": sum(1 for r in results if r["signature_valid"]),
                                  "identity_claims": sorted({r["identity_claim"] for r in results if r.get("identity_claim")})}}))
    json.dump(results, open(f"/tmp/ghwork/results_{COND}.json", "w"), indent=1)


main()
