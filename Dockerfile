FROM public.ecr.aws/lambda/provided:al2023@sha256:2ee274ca56b649cf592650fec77432c52a33658b0fa3f4816ec7f4c75516b402
COPY --chmod=0755 .build/bootstrap /var/runtime/bootstrap
CMD ["jaws-worker"]
