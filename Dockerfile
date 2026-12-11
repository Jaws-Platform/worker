FROM public.ecr.aws/lambda/provided:al2023@sha256:3dd0ea76d4e7b74f748d2310fa732f9fbdf3b6868705040f3bc1fc6659d3f44e
COPY --chmod=0755 .build/bootstrap /var/runtime/bootstrap
CMD ["jaws-worker"]
