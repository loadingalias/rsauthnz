//! Measure one join on a quiet host. Keep the store and journal connections open across builds.

use core::time::Duration;
use std::sync::Arc;
use std::time::Instant;

use super::tenant::{Vault, clock, configured};
use super::{Cluster, ECDSA, Postgres, migrate, pool, run, settings};

const STORES: usize = 1_000;
const SAMPLES: usize = 101;

/// Contract: idle sites leave the two pools available. A join does only the work in the server guide and
/// the reads of the site, policy, sign-in floor and CLI authority.
#[test]
#[ignore = "release measurement on a quiet host with PostgreSQL 19"]
fn a_thousand_idle_stores_share_the_pools_and_a_join_has_bounded_cost() {
    let options = ["-c", "log_line_prefix=%d ", "-c", "log_parameter_max_length=0"];
    let cluster = Cluster::configured(19, ECDSA, &options);
    let address = cluster.address();
    let measure = async {
        let store = pool(address, "postgres");
        let journal = pool(address, "journal");
        store
            .get()
            .await
            .expect("a connection")
            .execute("CREATE DATABASE journal", &[])
            .await
            .expect("the journal");
        migrate(&store, &journal).await.expect("the schema");
        let binding = |index| {
            Postgres::new(
                Arc::clone(&store),
                Arc::clone(&journal),
                settings(format!("site-{index}"), address),
            )
        };
        let mut sites = Vec::with_capacity(STORES);
        let first = Arc::<Vault>::default();
        let active = binding(0);
        let join = async || {
            configured(&first, 1)
                .build(active.clone(), &first, clock)
                .await
                .expect("the first site")
        };
        sites.push(join().await);
        for index in 1..STORES {
            let vault = Arc::default();
            let auth = configured(&vault, 1)
                .build(binding(index), &vault, clock)
                .await
                .expect("a new site");
            sites.push(auth);
        }
        // The query uses a connection of the store pool, so it adds no observer to the count.
        let rows = store
            .get()
            .await
            .expect("a connection")
            .query(
                "SELECT count(*) FILTER (WHERE datname = 'postgres'), count(*) FILTER (WHERE datname = 'journal') \
                 FROM pg_stat_activity WHERE backend_type = 'client backend'",
                &[],
            )
            .await
            .expect("the connections");
        let row = rows.get(0).expect("the counts");
        let open = (row.get::<i64>(0).expect("store"), row.get::<i64>(1).expect("journal"));
        println!("{} idle sites: {open:?} connections (store, journal)", sites.len());
        assert_eq!(open, (1, 1), "serial builds reuse each connection");

        // Let the first join move the mark past the initial site records.
        drop(join().await);
        let mut times = [Duration::ZERO; SAMPLES];
        for time in &mut times {
            let start = Instant::now();
            let auth = join().await;
            *time = start.elapsed();
            drop(auth);
        }
        times.sort_unstable();
        println!("{SAMPLES} joins: median {:?}", times[SAMPLES / 2]);

        // Each rspostgres exchange executes one statement, including BEGIN and COMMIT. Trace one untimed join.
        for pool in [&store, &journal] {
            pool.get()
                .await
                .expect("a connection")
                .execute("SET log_statement = 'all'", &[])
                .await
                .expect("statement counts");
        }
        let before = cluster.log().len();
        drop(join().await);
        let log = cluster.log();
        let trace = log.get(before..).expect("the log of the join");
        let statements = trace
            .lines()
            .filter(|line| line.contains("execute <unnamed>:") || line.contains("statement:"));
        // The final journal sync ends the start. All later statements read the site.
        let site = statements
            .clone()
            .rev()
            .take_while(|line| line.starts_with("postgres "))
            .count();
        let store = statements.clone().filter(|line| line.starts_with("postgres ")).count();
        let journal = statements.filter(|line| line.starts_with("journal ")).count();
        let counts = (
            store - site,
            site,
            journal,
            trace.matches("INSERT INTO rsauthnz_journal ").count(),
        );
        println!("join: {counts:?} (driver store trips, site reads, journal trips, journal appends)");
        // The driver reads the floor, mark and turns, then commits in five statements.
        // The site reads its key pair of records, policy, sign-in floor, CLI authority and first administrator binding.
        // The journal checks the instance, reads two pages, reserves the identity, refreshes and records the floors.
        assert_eq!(counts, (8, 5, 12, 4), "{trace}");
        drop(sites);
    };
    run(async {
        tokio::time::timeout(Duration::from_secs(120), measure)
            .await
            .expect("each idle site returns its connections");
    });
}
