#!/usr/bin/env python3
"""Run the same PG/HTTPS public consumer against source or exact candidate archives."""
import shutil
import tomllib

from package_proof import (
    ROOT, cargo, dependency_tables, prepare_sources, proof_arguments, provider_consumer,
    record_graph, selected_dependencies,
)


def main():
    args = proof_arguments(["pg-https"])
    package = ROOT / "tests/webhook-integration"
    manifest = tomllib.loads((package / "Cargo.toml").read_text())
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    _, deps = selected_dependencies(manifest, [], workspace)
    root, allowed = prepare_sources(args, deps, "webhook-")
    directory = root / "pg-https"
    shutil.copytree(package / "src/bin/webhook", directory / "src")
    lines = ['[package]', 'name = "webhook"', 'version = "0.1.0"', 'edition = "2024"',
             '[workspace]', 'resolver = "2"', *dependency_tables(deps, allowed)]
    (directory / "Cargo.toml").write_text("\n".join(lines) + "\n")
    shutil.copyfile(ROOT / "Cargo.lock", directory / "Cargo.lock")
    record_graph(
        directory, allowed, {"default", "producer", "consumer"},
        {"testkit", "testcontainers", "rss-runtime", "rss-transactional-messaging-amqp"},
        required_features={"rss-transactional-messaging-runtime": {"producer"}},
        required_dependencies=deps,
    )
    cargo(["build", "--locked", "--bin", "webhook"], directory)
    provider_consumer(
        directory, "webhook-integration", "suite", "examples::example_consumer",
        {"RSS_WEBHOOK_EXAMPLE": "webhook"},
    )
    shutil.rmtree(directory / "target")
    print("BEHAVIOR PASS webhook/pg-https: exact graph, PG and HTTPS signature", flush=True)


if __name__ == "__main__":
    main()
