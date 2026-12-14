# The control container of the lake labs (tools/verify/rustfs_move.sh,
# rustfs_expand.sh): signed S3, admin and Iceberg REST
# calls with a client certificate. Built locally as qs-verify-ctl:local,
# removed with the lab when QD_VERIFY_KEEP_IMAGE is not set.
FROM python:3.12-slim
RUN pip install --no-cache-dir boto3==1.40.* requests==2.32.*
WORKDIR /w
