# 独立公共节点的容器镜像（设计文档第 9 节）。在仓库根目录构建：
#   docker build -f docker/Dockerfile -t openfarlink .
# 运行。建议使用主机网络：经端口映射时，出站 UDP 的源端口可能被改写，影响打洞协助和可达性检查，
# 也无法使用 IPv6。防火墙放行 UDP 27272、27273 和 TCP 27272：
#   docker run -d --name openfarlink --restart unless-stopped --network host \
#     -v openfarlink:/var/lib/openfarlink openfarlink
#   docker exec openfarlink ofl status

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p ofl-daemon -p ofl-cli

FROM debian:bookworm-slim
COPY --from=build /src/target/release/ofld /src/target/release/ofl /usr/local/bin/
# 节点密钥保存在这里，丢失后节点 ID 会改变，请挂载卷
VOLUME /var/lib/openfarlink
EXPOSE 27272/udp 27273/udp 27272/tcp
ENTRYPOINT ["ofld", "run", "--public-only"]
