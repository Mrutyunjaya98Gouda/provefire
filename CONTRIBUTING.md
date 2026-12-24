# Contributing

`go vet ./... && go test -race ./...` checks everything that needs no other system. Some more tests change the machine, so run them only on one that you can throw away: `sudo go test ./...`, `sudo lab/ssh.sh`, and the lab in the [README](README.md#try-it).

- **No attacks in this repository.** A test of ProveFire itself uses a placeholder, such as writing a marker file.
- **A new protection needs a test that fails without it.**
- **Not knowing is an answer.** If something cannot be checked, the result is "unknown" or "inconclusive", never a pass.
- A new SIEM needs a lab with the real product, broken on purpose, like `lab/faults.py`.
- Do not weaken a test to make a build pass.
- The only dependency is the YAML reader. Keep it so.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/). One pull request for each topic.
