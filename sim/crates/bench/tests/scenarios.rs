use bench::scenarios::*;
use store::Store;

macro_rules! backend_tests {
    ($modname:ident, $backend:ty) => {
        mod $modname {
            use super::*;
            type B = $backend;

            fn mem() -> Store {
                Store::in_memory().unwrap()
            }

            fn run(r: anyhow::Result<Report>) {
                match r {
                    Ok(rep) => println!("{}", rep.render()),
                    Err(e) => panic!("{e:#}"),
                }
            }

            #[test]
            fn s1_basic_group() {
                run(s1_basic::<B>(mem()));
            }
            #[test]
            fn s2_offline_catch_up() {
                run(s2_offline::<B>(mem(), 2));
            }
            #[test]
            fn s2_offline_one_past_epoch() {
                run(s2_offline::<B>(mem(), 1));
            }
            #[test]
            fn s2_offline_no_past_epochs() {
                run(s2_offline::<B>(mem(), 0));
            }
            #[test]
            fn s3_removed_member_locked_out() {
                run(s3_remove::<B>(mem()));
            }
            #[test]
            fn s4_partition_without_ordering_forks() {
                run(s4_fork::<B>(mem()));
            }
            #[test]
            fn s5a_sequencer_partition_converges() {
                run(s5_sequencer_partition::<B>(mem()));
            }
            #[test]
            fn s5c_losing_add_is_rebuilt() {
                run(s5_sequencer_race_add::<B>(mem()));
            }
            #[test]
            fn s7a_sequencer_offline_wait() {
                run(s7_sequencer_offline::<B>(mem(), false));
            }
            #[test]
            fn s7b_sequencer_offline_handoff() {
                run(s7_sequencer_offline::<B>(mem(), true));
            }
            #[test]
            fn s8_retention_bounds_partition_length() {
                for mpe in [1usize, 2] {
                    for k in [1usize, 2, 3] {
                        let (sent, got) = s8_retention::<B>(mem(), k, mpe).unwrap();
                        let want = if k <= mpe { sent } else { 0 };
                        assert_eq!(got, want, "k={k} max_past_epochs={mpe}");
                    }
                }
            }
            #[test]
            fn s9a_fork_recovery_remover_wins() {
                run(s9_fork_recovery::<B>(mem(), true));
            }
            #[test]
            fn s9b_fork_recovery_remover_loses() {
                run(s9_fork_recovery::<B>(mem(), false));
            }
            #[test]
            fn s6_oob_tree_over_lora() {
                run(s6_constrained_oob::<B>(mem()));
            }
            #[test]
            fn s6_constrained_member_over_lora() {
                run(s6_constrained::<B>(mem(), mem(), lora::EU868_SF12, 0.1));
            }
            #[test]
            fn s5b_sequencer_race_rebases() {
                run(s5_sequencer_race::<B>(mem()));
            }
        }
    };
}

backend_tests!(openmls, openmls_be::OpenMls);
backend_tests!(mlsrs, mlsrs_be::MlsRs);
