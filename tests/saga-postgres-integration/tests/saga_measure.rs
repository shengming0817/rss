/* rss-ci
[[risk_group]]
id = "saga.measure-history"
owner_package = "rss-saga"
namespace = "history"
role = "measurement"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/measurement/history.rs","tests/measurement/recipe.rs"]

[[risk_group]]
id = "saga.measure-registration"
owner_package = "rss-saga-postgres"
namespace = "registration"
role = "measurement"
no_default_features = true
features = ["actions"]
owns_containers = true
test_inputs = ["tests/measurement/registration.rs","tests/measurement/recipe.rs"]
*/
//! Explicit measurements use the same harness, PostgreSQL version, load and provider settings on both builds.
//! Set a distinct absolute CI_ARTIFACTS for each run, for example
//! `export CI_ARTIFACTS="$PWD/.local-ci-runs/$(git rev-parse HEAD)/history-1000-32"`.
//! Create that directory and redirect the Make output to `"$CI_ARTIFACTS/run.log"`.
//! For each candidate, run `make ci CI_PART=tests CI_FILTER='binary(=saga_measure) and test(/^history::/)'`
//! with CI_MEASUREMENT='{"baseline":"<40-hex comparison SHA>","load":{"history_entries":1000,"steps":32},"configuration":{"pg_version_num":170006}}'.
//! For `test(/^registration::/)` change the run directory to `registration-100-1000-10000-32` and use load `{"populations":[100,1000,10000],"registrations":32}`.
//! The baseline field labels a pair. To measure an earlier compatible provider lacking this harness,
//! create a detached worktree at the harness revision, restore crates/saga/src, crates/saga-postgres/src
//! and crates/saga-postgres/migrations from the comparison SHA, and commit that comparison build.
//! Keep both run manifests and success outputs. Historical #3363 and #3265 used different workloads
//! and schemas. Their original paired results remain in those issues.
use saga_test_support as core_fixture;
#[path = "measurement/history.rs"]
mod history;
pub mod pg;
#[path = "measurement/recipe.rs"]
mod recipe;
#[path = "measurement/registration.rs"]
mod registration;
pub mod support;
