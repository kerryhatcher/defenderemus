default:
    @just --list

# Run the same checks as the CI workflow.
ci: lint test msrv security workflows maturity

lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked

test:
    cargo nextest run --workspace --all-features --locked
    cargo test --workspace --doc --all-features --locked

msrv:
    cargo +1.98.0 test -p defenderemus -p defenderemus-desktop --all-features --locked
    cargo +1.85.0 test -p defenderemus-core --all-features --locked

security:
    cargo deny --locked check
    cargo audit --deny warnings

workflows:
    actionlint
    zizmor --offline .github/workflows

maturity:
    bessemer
