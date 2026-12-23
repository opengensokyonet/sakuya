macro_rules! refresh_cases {
    () => {
        #[test]
        fn known_parameters_refresh_reset_support_and_the_bidirectional_limit() {
            let mut fixture = Fixture::new();
            fixture.remember(false, 0);
            fixture.establish();
            let (mut writer, _reader) = fixture.accept_peer_bidi();
            assert!(!fixture.peer_supports_reset_stream_at());
            assert!(matches!(
                reset_at(&mut writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));

            fixture.receive(true, 2, false);
            assert!(!fixture.peer_supports_reset_stream_at());
            assert!(matches!(
                reset_at(&mut writer),
                Err(ResetAtError::NotSupportedByPeer)
            ));
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));
            fixture.settle_received();

            assert!(fixture.peer_supports_reset_stream_at());
            reset_at(&mut writer).unwrap();
            assert!(fixture.open_bidi().is_ok());
            assert!(fixture.open_bidi().is_ok());
            assert!(matches!(
                fixture.open_bidi(),
                Err(TryOpenStreamError::AtLimit)
            ));
        }

        /// The set of an early layer answers before the peer's parameters of
        /// this handshake arrive.
        #[test]
        fn remembered_parameters_tell_the_reset_support() {
            for remembered in [false, true] {
                let mut fixture = Fixture::new();
                fixture.remember(remembered, 0);
                fixture.establish();
                assert_eq!(fixture.peer_supports_reset_stream_at(), remembered);
            }
        }
    };
}

pub(super) use refresh_cases;
