FROM public.ecr.aws/lambda/provided:al2023@sha256:fd2a64e55aae942494611d77d7517aa56688ce069da1bcd66c502422a733706d
COPY --chmod=0755 .build/bootstrap /var/runtime/bootstrap
CMD ["jaws-worker"]
