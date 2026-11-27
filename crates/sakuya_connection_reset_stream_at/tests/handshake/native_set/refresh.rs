macro_rules! refresh_cases {
    () => {
        #[test]
        fn known_parameters_refresh_reset_support_and_the_bidirectional_limit() {
            let mut fixture = Fixture::new();
            fixture.remember(false, 0);
            fixture.establish();
            let writer = fixture.accept_peer_bidi();
            assert!(matches!(
                fixture.reset_at(&writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));

            fixture.receive(true, 2, false);
            assert!(matches!(
                fixture.reset_at(&writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));
            fixture.settle_received();

            fixture.reset_at(&writer).unwrap();
            assert!(fixture.open_bidi().is_ok());
            assert!(fixture.open_bidi().is_ok());
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));
        }
    };
}

pub(super) use refresh_cases;
