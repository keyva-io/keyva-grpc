use clap::Parser;

mod service;

pub mod keyva_proto {
    tonic::include_proto!("keyva.v1");
}

#[derive(Parser)]
#[command(name = "keyva-grpc", about = "Keyva gRPC proxy", version)]
struct Cli {
    /// Upstream Keyva server URI
    #[arg(long, default_value = "keyva://127.0.0.1:6399")]
    upstream: String,

    /// gRPC listen address
    #[arg(long, default_value = "0.0.0.0:50051")]
    bind: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    tracing::info!(upstream = %cli.upstream, bind = %cli.bind, "starting keyva-grpc proxy");

    let addr = cli.bind.parse()?;
    let svc = service::KeyvaGrpcService::new(cli.upstream);

    tonic::transport::Server::builder()
        .add_service(keyva_proto::keyva_server::KeyvaServer::new(svc))
        .serve(addr)
        .await?;

    Ok(())
}
