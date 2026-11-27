macro_rules! build_cases {
    () => {
        #[test]
        fn absent_peer_parameters_do_not_allow_reliable_reset() {
            let mut fixture = Fixture::new();
            fixture.establish();
            let writer = fixture.accept_peer_bidi();
            assert!(matches!(
                fixture.reset_at(&writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
        }

        #[test]
        fn an_announced_parameter_allows_reliable_reset_at_construction() {
            let mut fixture = Fixture::new();
            fixture.receive(true, 1, true);
            fixture.establish();
            let writer = StreamWriterCredential::new(fixture.open_bidi().unwrap());
            fixture.reset_at(&writer).unwrap();
        }

        #[test]
        fn the_layer_uses_remembered_reset_support() {
            let mut fixture = Fixture::new();
            fixture.remember(true, 1);
            fixture.establish();
            let writer = StreamWriterCredential::new(fixture.open_bidi().unwrap());
            fixture.reset_at(&writer).unwrap();
        }
    };
}

pub(super) use build_cases;
