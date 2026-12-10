# attestation-probe

Throwaway repository for one experiment. Nothing here is a product, a service or a
piece of anyone's work. The account, the repository and every artifact in it are
deleted when the experiment is done.

The experiment: can a verifier that sees only an artifact and its signature tell
whether a human or an automated workflow produced it, and which claim carries that
distinction?

Three conditions, ten artifacts each:

- **H** — a commit made on a developer machine and signed with an SSH key registered
  to the account as a signing key.
- **A** — a commit made inside a GitHub Actions workflow and signed keylessly through
  the workflow's OIDC token, so the signing certificate names the workflow, not a person.
- **F** — forgery attempts from inside the workflow: sign with the human key, and
  present a workflow-issued signature as if a person had produced it.

Each artifact is a commit plus a detached signature over that commit's exact bytes,
so both conditions are signed in the same shape and the verifier has the same input
in each.

Run the workflow, then verify with `verify/verify.py`.
