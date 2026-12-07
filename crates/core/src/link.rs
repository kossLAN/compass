use std::io;

use bytes::Bytes;
use compass_proto::MAX_RELAY_FRAME;
use futures_util::SinkExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tokio_util::task::AbortOnDropHandle;

pub type Reader<S> = FramedRead<ReadHalf<S>, LengthDelimitedCodec>;
pub type Writer<S> = FramedWrite<WriteHalf<S>, LengthDelimitedCodec>;

pub fn split<S>(stream: S) -> (Reader<S>, Writer<S>)
where
    S: AsyncRead + AsyncWrite,
{
    let mut codec = LengthDelimitedCodec::builder();
    codec.max_frame_length(MAX_RELAY_FRAME);
    let (reader, writer) = tokio::io::split(stream);
    (codec.new_read(reader), codec.new_write(writer))
}

// the writer gets a task of its own so a burst of incoming frames never holds back the
// outgoing ones, which carry the acknowledgements of whatever is being relayed
pub fn send<S>(
    writer: Writer<S>,
    frames: mpsc::Receiver<Bytes>,
) -> impl Future<Output = io::Result<()>>
where
    S: AsyncWrite + Send + 'static,
{
    let task = AbortOnDropHandle::new(tokio::spawn(write(writer, frames)));
    async move {
        task.await
            .unwrap_or_else(|error| Err(io::Error::other(error)))
    }
}

async fn write<S>(mut writer: Writer<S>, mut frames: mpsc::Receiver<Bytes>) -> io::Result<()>
where
    S: AsyncWrite,
{
    while let Some(frame) = frames.recv().await {
        writer.feed(frame).await?;

        while let Ok(frame) = frames.try_recv() {
            writer.feed(frame).await?;
        }

        writer.flush().await?;
    }

    Ok(())
}
