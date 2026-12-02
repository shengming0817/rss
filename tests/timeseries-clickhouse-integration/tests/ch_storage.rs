#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/relay.rs"]
mod relay;
use relay::{Point, Relay, Stage};
use rss_timeseries_clickhouse::ProjectionProgress;
include!("support/store.rs");
mod ch_ack;
mod crash;
mod crash_child;
mod guard;
mod pg_ack;
mod publication;

mod late_write;
mod measurement;
mod permissions;
mod predecessor;
mod resources;
mod retention;
mod scale;
mod snapshot;
