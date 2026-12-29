use super::*;

impl<S: ComparedSet> Run<S> {
    pub(super) fn write(&mut self) -> String {
        let place = self.random.pick(self.writers.len());
        let waker = self.waker();
        let cx = &mut Context::from_waker(&waker);
        let (code, len) = (self.code(), self.random.below(40) as usize);
        let writer = &mut self.writers[place];
        let mut text = format!("{:?} ", writer.stream_id());
        match self.random.below(19) {
            16.. => {
                let writes: Vec<_> = (0..1 + self.random.below(4))
                    .map(|_| (self.random.one_in(3), self.random.below(40) as usize))
                    .collect();
                // another handle may write, close or reset the stream after the
                // first write
                let mut other = (writer.clone(), self.random.below(8));
                let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
                let mut view = visit(writer, &options);
                for (at, (lend, len)) in writes.into_iter().enumerate() {
                    if lend {
                        let written =
                            lend_segment::<Writer<S>, _, _>(&mut view, cx, some(len + 1), |lent| {
                                let granted = lent.granted().get();
                                lent.buffer().put_bytes(3, granted);
                                Ok::<_, ()>(granted)
                            });
                        note(&mut text, "lend in a view", (len, written));
                    } else {
                        let mut input = Bytes::from(vec![4; len]);
                        let written = write_segment::<Writer<S>>(&mut view, cx, &mut input);
                        note(&mut text, "write in a view", (len, written));
                    }
                    // taken at once: the strategy's publisher forgets an
                    // intent that is withdrawn before it is taken
                    {
                        let publish = &mut self.lender.0.borrow_mut().publish;
                        self.published.extend(S::published(publish, &self.intake));
                    }
                    let (other, does) = &mut other;
                    match (at, *does) {
                        (0, 0) => note(&mut text, "close beside it", other.close()),
                        (0, 1) => note(&mut text, "reset beside it", other.reset(code)),
                        (0, 2 | 3) => {
                            let mut input = Bytes::from(vec![5; 3]);
                            let written = write_once(other, cx, &mut input);
                            note(&mut text, "write beside it", written);
                        }
                        _ => {}
                    }
                }
            }
            0..6 => {
                // a long one is taken without a copy
                let long = self.random.one_in(4);
                let len = if long { 1025 + len } else { len };
                let mut input = Bytes::from(vec![1; len]);
                let written = write_once(writer, cx, &mut input);
                note(&mut text, "write", (len, written));
            }
            6 | 7 => {
                let wanted = some(len + 1);
                let put = self.random.below(4) > 0;
                // another handle may close the stream in the meantime
                let mut other = self.random.one_in(4).then(|| writer.clone());
                let mut closed = None;
                let options = SendOptions::new(Urgency::default(), AnyActiveLinkPath);
                let written = lend_segment::<Writer<S>, _, _>(
                    &mut visit(writer, &options),
                    cx,
                    wanted,
                    |lent| {
                        closed = other.as_mut().map(|other| other.close());
                        if put {
                            let granted = lent.granted().get();
                            lent.buffer().put_bytes(1, granted);
                            Ok(granted)
                        } else {
                            Err(())
                        }
                    },
                );
                note(&mut text, "write_lent", (wanted, written, closed));
            }
            8 | 9 => note(&mut text, "close", writer.close()),
            10 if self.random.one_in(2) => note(&mut text, "reset", writer.reset(code)),
            10 | 11 => {
                let flushed = pin!(writer.flush()).poll(cx);
                note(&mut text, "flush", flushed);
            }
            12 if self.random.one_in(2) => {
                note(&mut text, "final size", writer.poll_final_size(cx));
            }
            12 | 13 => {
                let mut writer = writer.clone();
                let wait =
                    Box::pin(async move { Given::Acknowledged(writer.confirmation().await) });
                let polled = self.poll(self.step, wait);
                note(&mut text, "confirmation", polled);
            }
            14 => {
                drop(self.writers.remove(place));
                text += "drop the writer";
            }
            _ => {
                let writer = writer.clone();
                self.writers.push(writer);
                text += "clone the writer";
            }
        }
        text
    }

    pub(super) fn read(&mut self) -> String {
        let place = self.random.pick(self.readers.len());
        let waker = self.waker();
        let cx = &mut Context::from_waker(&waker);
        let (code, len) = (self.code(), 1 + self.random.below(40) as usize);
        let reader = &mut self.readers[place];
        let mut text = format!("{:?} ", reader.stream_id());
        match self.random.below(17) {
            14 => {
                let answer = reader.poll_peer_end(cx);
                if let Poll::Ready(Ok(known)) = answer {
                    // An existing reset is immediately observable again.
                    let next = reader.poll_peer_reset(cx, ResetWhen::Any);
                    note(&mut text, "final size after", (known, next));
                } else {
                    note(&mut text, "peer's final size", answer);
                }
            }
            15 => {
                let offset = v(self.random.below(80));
                let beyond = reader.poll_beyond(cx, offset);
                note(&mut text, "accounted beyond", (offset, beyond));
            }
            16 => note(&mut text, "accounted end", reader.accounted_end()),
            0..7 => {
                let mut into = Vec::new().limit(len);
                let read = read_into(reader, cx, &mut into);
                note(&mut text, "read", (len, read, into.into_inner()));
                // has a small read reported
                let mut no_room: &mut [u8] = &mut [];
                let read = read_into(reader, cx, &mut no_room);
                note(&mut text, "nothing", read);
            }
            7 => note(&mut text, "stop", reader.stop(code)),
            8 if self.random.one_in(2) => {
                reader.abort_reading(code);
                text += "abort reading";
            }
            8 | 9 => note(&mut text, "reading_ended", reader.reading_ended()),
            10 | 11 => note(
                &mut text,
                "peer reset",
                reader.poll_peer_reset(cx, ResetWhen::Any),
            ),
            12 => {
                drop(self.readers.remove(place));
                text += "drop the reader";
            }
            _ => {
                let reader = reader.clone();
                self.readers.push(reader);
                text += "clone the reader";
            }
        }
        text
    }
}
