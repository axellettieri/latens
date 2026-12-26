# Contributing to Latens

Thank you for your interest. Latens is experimental, and every kind of help counts: running a node,
reporting a problem, correcting a translation, reviewing the design, writing code.

## Run a node

The most useful contribution today is a node that stays on, with its ports open: the more
independent operators there are, the better the network protects everyone. The guide is
[Run a Latens node on a server](docs/run-a-node.md). Before you start, read the [weaknesses](README.md#weaknesses): the IP address of a relay is public.

## Report a problem

Open an [issue](https://github.com/latens-network/latens/issues/new/choose); the form asks for:

- the version (*Status* tab, or `latens --version`) and the operating system;
- what you did, what you expected and what happened instead;
- the messages shown in the interface, or the relevant lines of the log.

**Before posting, remove IP addresses, pseudonyms, file names and private share codes.** Never publish the
interface address stored in `interfaccia.txt`: it contains the access token.

## Report a vulnerability

Please do not open a public issue. Use
[private reporting](https://github.com/latens-network/latens/security/advisories/new) on GitHub, describing
the attack, what it reveals or breaks, and the version. Known limits are listed in the
[threat model](docs/modello-minacce.md) (in Italian): a cheaper way to exploit one of them, or a way to
remove it, is still worth reporting.

## Propose a change

For anything larger than a small fix, open an issue first: changes to the protocol affect every node, and
some choices that look odd have a reason written in `docs/`. Two principles are not negotiable:

- **no owner:** nothing that gives one person or organisation control over the network;
- **honesty about limits:** a change that weakens privacy, or a limit that is discovered, is documented.

Then:

1. Fork the repository and create a branch from `master`.
2. Keep each pull request to one topic, and explain the reason for the change, not only what it does.
3. Add a test that fails without your change, when possible.
4. Do not reformat files you are not changing.

Code comments and design documents are mostly in Italian. English is equally welcome, in code, issues and
pull requests.

By contributing you agree that your work is licensed under both the MIT and the Apache 2.0 licences, like
the rest of the project.

## Build and test

You need a stable [Rust](https://rustup.rs) toolchain and a C compiler (on Windows, the Visual Studio
Build Tools).

```text
cargo build --release -p latens-node --bin latens --bin latens-app
cargo test --workspace
python3 scripts/check-i18n.py
```

To see the whole flow on one computer, without joining the network:

```text
cargo run --release -p latens-node --bin latens -- demo --size-mb 64 --providers 3
```

[`docs/protocol.md`](docs/protocol.md) explains how Latens works and where things are in the source.
`sim/` contains a network model and a test bench that runs real nodes, useful to measure the effect of a
change on traffic.

## Translate

Each language is one JSON file. See [`TRANSLATING.md`](TRANSLATING.md): no programming is needed.
