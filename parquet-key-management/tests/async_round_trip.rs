use arrow_array::{ArrayRef, Float32Array, Int32Array, RecordBatch};
use futures::TryStreamExt;
use parquet::arrow::arrow_reader::ArrowReaderOptions;
use parquet::arrow::{AsyncArrowWriter, ParquetRecordBatchStreamBuilder};
use parquet::encryption::decrypt::FileDecryptionProperties;
use parquet::encryption::encrypt::FileEncryptionProperties;
use parquet::errors::Result;
use parquet::file::properties::WriterProperties;
use parquet_key_management::crypto_factory::{
    CryptoFactory, DecryptionConfiguration, EncryptionConfiguration,
};
use parquet_key_management::kms::KmsConnectionConfig;
use parquet_key_management::test_kms::TestAsyncKmsClientFactory;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite};

#[allow(dead_code)]
async fn write_with_keys_and_read_with_async_kms<CF, RF, Fut>(
    crypto_factory_fn: CF,
    round_trip_fn: RF,
) where
    CF: Fn(TestAsyncKmsClientFactory) -> CryptoFactory,
    RF: Fn(Arc<FileEncryptionProperties>, Arc<FileDecryptionProperties>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let footer_key = b"0123456789012345";
    let encryption_properties = FileEncryptionProperties::builder(footer_key.to_vec())
        .build()
        .unwrap();

    let crypto_factory = crypto_factory_fn(TestAsyncKmsClientFactory::with_default_keys());
    let kms_config = Arc::new(KmsConnectionConfig::default());
    let decryption_config = DecryptionConfiguration::builder().build();
    let decryption_properties = crypto_factory
        .file_decryption_properties(kms_config, decryption_config)
        .unwrap();

    let result = round_trip_fn(encryption_properties, decryption_properties).await;

    match result {
        Ok(_) => panic!("Expected an error when reading encrypted Parquet that doesn't use a KMS"),
        Err(err) => {
            let message = err.to_string();
            assert!(message.contains(". Perhaps this file was encrypted without using a KMS"));
        }
    }
}

#[allow(dead_code)]
async fn multi_file_round_trip_with_async_kms<CF, RF, Fut>(crypto_factory_fn: CF, round_trip_fn: RF)
where
    CF: Fn(Arc<TestAsyncKmsClientFactory>) -> CryptoFactory,
    RF: Fn(Arc<FileEncryptionProperties>, Arc<FileDecryptionProperties>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let encryption_config = EncryptionConfiguration::builder("kf".into())
        .set_double_wrapping(true)
        .add_column_key("kc1".into(), vec!["x".into()])
        .add_column_key("kc2".into(), vec!["y".into(), "z".into()])
        .set_cache_lifetime(None)
        .build()
        .unwrap();

    let write_client_factory = Arc::new(TestAsyncKmsClientFactory::with_default_keys());
    let read_client_factory = Arc::new(TestAsyncKmsClientFactory::with_default_keys());

    let write_crypto_factory = crypto_factory_fn(write_client_factory.clone());
    let read_crypto_factory = crypto_factory_fn(read_client_factory.clone());

    let kms_config = Arc::new(KmsConnectionConfig::default());

    for _ in 0..5 {
        let encryption_properties = write_crypto_factory
            .file_encryption_properties(kms_config.clone(), &encryption_config)
            .unwrap();

        let decryption_config = DecryptionConfiguration::builder().build();
        let decryption_properties = read_crypto_factory
            .file_decryption_properties(kms_config.clone(), decryption_config)
            .unwrap();

        round_trip_fn(encryption_properties, decryption_properties)
            .await
            .unwrap()
    }

    assert_eq!(write_client_factory.keys_wrapped(), 3);
    assert_eq!(read_client_factory.keys_unwrapped(), 3);
}

#[allow(dead_code)]
async fn round_trip_parquet_with_properties<W, R, CFut, OFut, CFn, OFn>(
    create_fn: CFn,
    open_fn: OFn,
    encryption_properties: Arc<FileEncryptionProperties>,
    decryption_properties: Arc<FileDecryptionProperties>,
) -> Result<()>
where
    W: AsyncWrite + Send + Unpin,
    R: AsyncRead + AsyncSeek + Send + Unpin + 'static,
    CFn: Fn(&Path) -> CFut,
    OFn: Fn(&Path) -> OFut,
    CFut: Future<Output = Result<W>>,
    OFut: Future<Output = Result<R>>,
{
    let temp_dir = TempDir::new()?;
    let file_path = temp_dir.path().join("test_file.parquet");

    let ids = Int32Array::from(vec![0, 1, 2, 3, 4, 5]);
    let x_vals = Float32Array::from(vec![0.0, 0.1, 0.2, 0.3, 0.4, 0.5]);
    let y_vals = Float32Array::from(vec![1.0, 1.1, 1.2, 1.3, 1.4, 1.5]);
    let z_vals = Float32Array::from(vec![2.0, 2.1, 2.2, 2.3, 2.4, 2.5]);
    let write_batch = RecordBatch::try_from_iter(vec![
        ("id", Arc::new(ids) as ArrayRef),
        ("x", Arc::new(x_vals) as ArrayRef),
        ("y", Arc::new(y_vals) as ArrayRef),
        ("z", Arc::new(z_vals) as ArrayRef),
    ])?;

    {
        let file = create_fn(&file_path).await?;

        let writer_properties = WriterProperties::builder()
            .with_file_encryption_properties(encryption_properties)
            .build();

        let mut writer =
            AsyncArrowWriter::try_new(file, write_batch.schema(), Some(writer_properties))?;

        writer.write(&write_batch).await?;
        writer.close().await?;
    }

    let reader_options =
        ArrowReaderOptions::new().with_file_decryption_properties(decryption_properties);

    let file = open_fn(&file_path).await?;

    let builder = ParquetRecordBatchStreamBuilder::new_with_options(file, reader_options).await?;
    let stream = builder.build()?;
    let results = stream.try_collect::<Vec<_>>().await?;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0], write_batch);

    Ok(())
}

#[cfg(feature = "async-std")]
#[test]
fn write_with_keys_and_read_with_async_kms_async_std() {
    async_std::task::block_on(async {
        write_with_keys_and_read_with_async_kms(
            CryptoFactory::new_async_with_async_std,
            round_trip_parquet_with_properties_async_std,
        )
        .await
    })
}

#[cfg(feature = "async-std")]
#[test]
fn multi_file_round_trip_with_async_kms_async_std() {
    async_std::task::block_on(async {
        multi_file_round_trip_with_async_kms(
            CryptoFactory::new_async_with_async_std,
            round_trip_parquet_with_properties_async_std,
        )
        .await
    })
}

#[cfg(feature = "async-std")]
async fn round_trip_parquet_with_properties_async_std(
    encryption_properties: Arc<FileEncryptionProperties>,
    decryption_properties: Arc<FileDecryptionProperties>,
) -> Result<()> {
    use async_compat::CompatExt;

    round_trip_parquet_with_properties(
        |path| {
            let path = path.to_owned();
            async move { Ok(async_std::fs::File::create(path).await?.compat()) }
        },
        |path| {
            let path = path.to_owned();
            async move { Ok(async_std::fs::File::open(path).await?.compat()) }
        },
        encryption_properties,
        decryption_properties,
    )
    .await
}

#[cfg(feature = "smol")]
#[test]
fn write_with_keys_and_read_with_async_kms_smol() {
    smol::future::block_on(smol::LocalExecutor::new().run(async {
        write_with_keys_and_read_with_async_kms(
            CryptoFactory::new_async_with_smol,
            round_trip_parquet_with_properties_smol,
        )
        .await
    }))
}

#[cfg(feature = "smol")]
#[test]
fn multi_file_round_trip_with_async_kms_smol() {
    smol::future::block_on(smol::LocalExecutor::new().run(async {
        multi_file_round_trip_with_async_kms(
            CryptoFactory::new_async_with_smol,
            round_trip_parquet_with_properties_smol,
        )
        .await
    }))
}

#[cfg(feature = "smol")]
async fn round_trip_parquet_with_properties_smol(
    encryption_properties: Arc<FileEncryptionProperties>,
    decryption_properties: Arc<FileDecryptionProperties>,
) -> Result<()> {
    use async_compat::CompatExt;

    round_trip_parquet_with_properties(
        |path| {
            let path = path.to_owned();
            async move { Ok(smol::fs::File::create(path).await?.compat()) }
        },
        |path| {
            let path = path.to_owned();
            async move { Ok(smol::fs::File::open(path).await?.compat()) }
        },
        encryption_properties,
        decryption_properties,
    )
    .await
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn write_with_keys_and_read_with_async_kms_tokio() {
    write_with_keys_and_read_with_async_kms(
        CryptoFactory::new_async_with_tokio,
        round_trip_parquet_with_properties_tokio,
    )
    .await
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn multi_file_round_trip_with_async_kms_tokio() {
    multi_file_round_trip_with_async_kms(
        CryptoFactory::new_async_with_tokio,
        round_trip_parquet_with_properties_tokio,
    )
    .await
}

#[cfg(feature = "tokio")]
async fn round_trip_parquet_with_properties_tokio(
    encryption_properties: Arc<FileEncryptionProperties>,
    decryption_properties: Arc<FileDecryptionProperties>,
) -> Result<()> {
    round_trip_parquet_with_properties(
        |path| {
            let path = path.to_owned();
            async move { Ok(tokio::fs::File::create(path).await?) }
        },
        |path| {
            let path = path.to_owned();
            async move { Ok(tokio::fs::File::open(path).await?) }
        },
        encryption_properties,
        decryption_properties,
    )
    .await
}

/// Requests that wait for another request to create the value they need
mod waiting_for_another_request {
    use parquet_key_management::crypto_factory::{
        CryptoFactory, DecryptionConfiguration, EncryptionConfiguration,
    };
    use parquet_key_management::errors::Result;
    use parquet_key_management::kms::{
        KmsClient, KmsClientFactory, KmsClientRef, KmsConnectionConfig, KmsConnectionInfo,
    };
    use parquet_key_management::test_kms::TestKmsClientFactory;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    #[cfg(feature = "tokio")]
    mod with_tokio_bridge {
        use super::*;
        use parquet_key_management::kms::{
            AsyncKmsClient, AsyncKmsClientFactory, AsyncKmsClientRef,
        };
        use parquet_key_management::test_kms::TestAsyncKmsClientFactory;

        /// Wait for something that needs a worker of the current Tokio runtime,
        /// as a network request does
        async fn use_a_worker() {
            tokio::spawn(async {}).await.unwrap();
        }

        /// KMS client whose calls need a worker of the Tokio runtime they are awaited on
        struct WorkerNeedingKmsClient(AsyncKmsClientRef);

        #[async_trait::async_trait]
        impl AsyncKmsClient for WorkerNeedingKmsClient {
            async fn wrap_key(
                &self,
                key_bytes: &[u8],
                master_key_identifier: &str,
            ) -> Result<String> {
                use_a_worker().await;
                self.0.wrap_key(key_bytes, master_key_identifier).await
            }

            async fn unwrap_key(
                &self,
                wrapped_key: &str,
                master_key_identifier: &str,
            ) -> Result<Vec<u8>> {
                use_a_worker().await;
                self.0.unwrap_key(wrapped_key, master_key_identifier).await
            }
        }

        /// KMS client factory that needs a worker of the Tokio runtime to create a client
        struct WorkerNeedingKmsClientFactory(TestAsyncKmsClientFactory);

        #[async_trait::async_trait]
        impl AsyncKmsClientFactory for WorkerNeedingKmsClientFactory {
            async fn create_client(&self, info: &KmsConnectionInfo) -> Result<AsyncKmsClientRef> {
                use_a_worker().await;
                let client = self.0.create_client(info).await?;
                Ok(Arc::new(WorkerNeedingKmsClient(client)))
            }
        }

        fn worker_needing_crypto_factory() -> Arc<CryptoFactory> {
            Arc::new(CryptoFactory::new_async_with_tokio(
                WorkerNeedingKmsClientFactory(TestAsyncKmsClientFactory::with_default_keys()),
            ))
        }

        /// Write a footer key with one factory, then read it in two concurrent requests
        /// with another factory, on a Tokio runtime with a single worker
        fn read_footer_key_concurrently_on_a_single_worker(
            writing_factory: &CryptoFactory,
            reading_factory: Arc<CryptoFactory>,
            double_wrapping: bool,
        ) {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .build()
                .unwrap();
            let kms_config = Arc::new(KmsConnectionConfig::default());
            let encryption_config = EncryptionConfiguration::builder("kf".into())
                .set_double_wrapping(double_wrapping)
                .build()
                .unwrap();
            let encryption_properties = runtime
                .block_on(async {
                    writing_factory
                        .file_encryption_properties(kms_config.clone(), &encryption_config)
                })
                .unwrap();
            let footer_key = encryption_properties.footer_key().clone();
            let footer_key_metadata = encryption_properties.footer_key_metadata().cloned();

            let (sender, receiver) = mpsc::channel();
            runtime.spawn(async move {
                // Spawned from the only worker, so both requests are queued before either starts
                let requests: Vec<_> = (0..2)
                    .map(|_| {
                        let decryption_properties = reading_factory
                            .file_decryption_properties(
                                kms_config.clone(),
                                DecryptionConfiguration::builder().build(),
                            )
                            .unwrap();
                        let footer_key_metadata = footer_key_metadata.clone();
                        tokio::spawn(async move {
                            decryption_properties
                                .footer_key(footer_key_metadata.as_deref())
                                .map(|key| key.into_owned())
                        })
                    })
                    .collect();
                let mut footer_keys = Vec::new();
                for request in requests {
                    footer_keys.push(request.await.unwrap().unwrap());
                }
                sender.send(footer_keys).unwrap();
            });
            let footer_keys = receiver.recv_timeout(Duration::from_secs(10));
            runtime.shutdown_background();

            match footer_keys {
                Ok(footer_keys) => assert_eq!(footer_keys, vec![footer_key; 2]),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("Deadlock waiting for another request")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("A request panicked"),
            }
        }

        /// A request waiting for another request to unwrap the same key must not keep the
        /// runtime's only worker from the KMS call it is waiting for
        #[test]
        fn concurrent_requests_for_one_key_complete_on_a_single_tokio_worker() {
            // Writing with the same factory creates its KMS client, so the requests
            // only wait for the key encryption key to be unwrapped
            let crypto_factory = worker_needing_crypto_factory();
            read_footer_key_concurrently_on_a_single_worker(
                &crypto_factory,
                crypto_factory.clone(),
                true,
            );
        }

        /// A request waiting for another request to create the KMS client must not keep the
        /// runtime's only worker from the client creation it is waiting for
        #[test]
        fn concurrent_requests_for_one_kms_client_complete_on_a_single_tokio_worker() {
            // The reading factory has no KMS client yet, and without double wrapping there is
            // no key encryption key to wait for, so both requests get to creating the client
            read_footer_key_concurrently_on_a_single_worker(
                &worker_needing_crypto_factory(),
                worker_needing_crypto_factory(),
                false,
            );
        }
    }

    /// Synchronous KMS client that reports when it starts to unwrap a key and then takes a while
    struct SlowKmsClient {
        client: KmsClientRef,
        unwrap_started: Mutex<mpsc::Sender<()>>,
    }

    impl KmsClient for SlowKmsClient {
        fn wrap_key(&self, key_bytes: &[u8], master_key_identifier: &str) -> Result<String> {
            self.client.wrap_key(key_bytes, master_key_identifier)
        }

        fn unwrap_key(&self, wrapped_key: &str, master_key_identifier: &str) -> Result<Vec<u8>> {
            self.unwrap_started.lock().unwrap().send(()).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            self.client.unwrap_key(wrapped_key, master_key_identifier)
        }
    }

    struct SlowKmsClientFactory {
        factory: TestKmsClientFactory,
        unwrap_started: Mutex<mpsc::Sender<()>>,
    }

    impl KmsClientFactory for SlowKmsClientFactory {
        fn create_client(&self, info: &KmsConnectionInfo) -> Result<KmsClientRef> {
            Ok(Arc::new(SlowKmsClient {
                client: self.factory.create_client(info)?,
                unwrap_started: Mutex::new(self.unwrap_started.lock().unwrap().clone()),
            }))
        }
    }

    /// With a synchronous KMS client, a waiting request must only block its thread. Tokio
    /// doesn't allow `block_in_place` in a `LocalSet`, so using it for the wait would panic.
    #[test]
    fn request_with_sync_kms_waits_in_a_tokio_local_set() {
        let (unwrap_started, unwrap_has_started) = mpsc::channel();
        let crypto_factory = CryptoFactory::new(SlowKmsClientFactory {
            factory: TestKmsClientFactory::with_default_keys(),
            unwrap_started: Mutex::new(unwrap_started),
        });
        let kms_config = Arc::new(KmsConnectionConfig::default());
        let encryption_config = EncryptionConfiguration::builder("kf".into())
            .build()
            .unwrap();
        let encryption_properties = crypto_factory
            .file_encryption_properties(kms_config.clone(), &encryption_config)
            .unwrap();
        let footer_key = encryption_properties.footer_key().clone();
        let footer_key_metadata = encryption_properties.footer_key_metadata().cloned();
        let decryption_properties = || {
            crypto_factory
                .file_decryption_properties(
                    kms_config.clone(),
                    DecryptionConfiguration::builder().build(),
                )
                .unwrap()
        };

        let creating = decryption_properties();
        let waiting = decryption_properties();
        let creator = std::thread::spawn({
            let footer_key_metadata = footer_key_metadata.clone();
            move || {
                creating
                    .footer_key(footer_key_metadata.as_deref())
                    .map(|key| key.into_owned())
            }
        });
        unwrap_has_started.recv().unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let waiter_key = runtime.block_on(tokio::task::LocalSet::new().run_until(async {
            waiting
                .footer_key(footer_key_metadata.as_deref())
                .map(|key| key.into_owned())
        }));

        assert_eq!(waiter_key.unwrap(), footer_key);
        assert_eq!(creator.join().unwrap().unwrap(), footer_key);
        // The waiting request used the key that the other request unwrapped
        assert!(unwrap_has_started.try_recv().is_err());
    }
}
