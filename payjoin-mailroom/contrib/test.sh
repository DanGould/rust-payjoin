#!/usr/bin/env bash
set -e

cargo test --locked --package payjoin-mailroom --verbose --all-features --lib
cargo test --locked --package payjoin-mailroom --verbose --all-features --test integration
cargo test --locked --package payjoin-mailroom --verbose --all-features --test ohttp_gateway
cargo test --locked --package payjoin-mailroom --verbose --all-features --bin ohttp-gateway
