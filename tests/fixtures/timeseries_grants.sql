GRANT USAGE ON SCHEMA rss_timeseries TO ts_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA rss_timeseries TO ts_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA rss_timeseries TO ts_runtime;
DO $$
DECLARE restricted regprocedure;
BEGIN
 FOR restricted IN
  SELECT routine FROM unnest(ARRAY[
   to_regprocedure('rss_timeseries.create_partition(bigint,bigint)'),
   to_regprocedure('rss_timeseries.integer_now()'),
   to_regprocedure('rss_timeseries.project_gauge()')
  ]) routine WHERE routine IS NOT NULL
 LOOP
  EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM ts_runtime', restricted);
 END LOOP;
END $$;
