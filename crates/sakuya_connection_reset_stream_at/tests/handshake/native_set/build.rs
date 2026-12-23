macro_rules! build_cases {
    () => {
        #[test]
        fn absent_peer_parameters_do_not_allow_reliable_reset() {
            let mut fixture = Fixture::new();
            fixture.establish();
            let (mut writer, _reader) = fixture.accept_peer_bidi();
            assert!(matches!(
                reset_at(&mut writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
        }

        #[test]
        fn an_announced_parameter_allows_reliable_reset_at_construction() {
            let mut fixture = Fixture::new();
            fixture.receive(true, 1, true);
            fixture.establish();
            let (mut writer, _reader) = fixture.open_bidi().unwrap();
            reset_at(&mut writer).unwrap();
        }

        #[test]
        fn the_layer_uses_remembered_reset_support() {
            let mut fixture = Fixture::new();
            fixture.remember(true, 1);
            fixture.establish();
            let (mut writer, _reader) = fixture.open_bidi().unwrap();
            reset_at(&mut writer).unwrap();
        }
    };
}

pub(super) use build_cases;
