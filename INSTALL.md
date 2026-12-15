# Installing FunnelRecon v6

FunnelRecon is a Go program. You build it once, then run the `funnelrecon`
binary. These steps are written for **WSL / Ubuntu / Kali / Debian** and match
a real working setup.

---

## Requirements

- **Go 1.23 or newer**
- **A C compiler (`gcc`)** — the SQLite history database (`-diff`) needs it
- **git**

---

## 1. Install the build tools

```bash
sudo apt update
sudo apt install -y git build-essential wget unzip
```

`build-essential` provides `gcc`. Without it the build fails with
`cgo: C compiler "gcc" not found`.

## 2. Install Go (skip if `go version` already prints 1.23+)

The `golang` apt package is often too old, so install from go.dev:

```bash
wget https://go.dev/dl/go1.23.4.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.23.4.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc
go version      # must print go1.23 or newer
```

## 3. Get the source and build

**From the zip** (what you have):

```bash
cd ~
unzip -o ~/FunnelRecon-v6.zip        # creates ~/FunnelRecon
cd FunnelRecon
go mod tidy
CGO_ENABLED=1 go build -o funnelrecon ./cmd/funnelrecon
```

> On WSL, if the zip is in your Windows Downloads, find it first:
> `ls -t /mnt/c/Users/*/Downloads/FunnelRecon-v6*.zip | head -1`
> then `unzip -o "<that path>" -d ~/`.

**Or from GitHub:**

```bash
git clone https://github.com/sydneyspider/Funnel-Recon.git
cd Funnel-Recon
ls go.mod 2>/dev/null || cd FunnelRecon      # handles a nested folder
go mod tidy
CGO_ENABLED=1 go build -o funnelrecon ./cmd/funnelrecon
```

You can also just run `make build` (or `make release` to also run tests).

## 4. Install it system-wide

```bash
sudo cp funnelrecon /usr/local/bin/
funnelrecon -h        # shows the colored, grouped help
```

Now `funnelrecon` works from any folder.

---

## 5. First run

```bash
# Save your usual flags once so you stop retyping them:
funnelrecon -authorized -rps 2 -workers 3 -H 'X-Bug-Bounty: yourhandle' \
  -profile standard -save-config

# Then just name an AUTHORIZED target:
funnelrecon -d target.com -outdir out/target

# Open the dashboard:
xdg-open out/target/report.html     # or open report.html from your file browser
```

> Only scan domains you are authorized to test. `-authorized` is your
> confirmation that you have permission for the whole scope.

---

## 6. (Optional) AI triage keys

FunnelRecon can send its **secret-free** recon summary to a free LLM for triage.
Add any one key to `~/.bashrc`, then `source ~/.bashrc`:

```bash
export GROQ_API_KEY=...          # free, fast
export GEMINI_API_KEY=...        # free
export OPENROUTER_API_KEY=...    # free models
# paid, optional later: OPENAI_API_KEY, (others)
```

Test them, then run with AI:

```bash
funnelrecon -ai-check
funnelrecon -d target.com -authorized -outdir out/target -ai
```

Each key is sent only to its own provider, never to your target or into output.
Model names auto-recover if a provider retires one.

---

## Updating to a newer version

```bash
# from a new zip:
unzip -o ~/FunnelRecon-v6.zip -d ~/
cd ~/FunnelRecon && go mod tidy && CGO_ENABLED=1 go build -o funnelrecon ./cmd/funnelrecon
sudo cp funnelrecon /usr/local/bin/

# removing an old install first (optional):
sudo rm -f /usr/local/bin/funnelrecon && hash -r
```

Confirm you got the new build:

```bash
funnelrecon -h | grep -- '-all'     # newest builds list the -all flag
```

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `./funnelrecon: No such file or directory` | Not built, or wrong folder. Run the `go build` line inside the repo. |
| `funnelrecon: command not found` | Built but not installed system-wide. Run it as `./funnelrecon`, or do step 4. |
| `cgo: C compiler "gcc" not found` | `sudo apt install -y build-essential`, rebuild with `CGO_ENABLED=1`. |
| `go.mod requires go >= 1.23` | Go too old. Redo step 2. |
| `missing go.sum entry` | Run `go mod tidy`, then rebuild. |
| `undefined: SafeSource` (or similar) | Incomplete source — re-unzip the full zip and rebuild. |
| `unzip: command not found` | `sudo apt install -y unzip`. |
| Help lacks `-all` / `-show-secrets` | You're on an older build; rebuild from the latest zip. |

---

## Windows / macOS

- **Windows:** install [WSL](https://learn.microsoft.com/windows/wsl/install)
  (Ubuntu) and follow the Linux steps inside it. Your Windows Downloads folder
  is at `/mnt/c/Users/<you>/Downloads/` from WSL.
- **macOS:** `brew install go`, `xcode-select --install` (for the C compiler),
  then follow step 3.

See `CHEATSHEET.md` for every flag, the AI modes, and ready-to-run recipes.
