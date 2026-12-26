#!/usr/bin/env bash
# Removes everything that deploy.sh created. The Kiro key stays, because it is yours.
set -euo pipefail
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
BUILDER=isolation-demo-builder STACK=IsolationDemo
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"

if [ "${1:-}" != --yes ]; then
  read -rp "将从账户 $ACCOUNT 删除整个演示，包括登录用户和知识库。输入 yes 继续: " answer
  [ "$answer" = yes ] || { echo "已取消。"; exit 1; }
fi

status_of() { # only an answer that says so counts as deleted, not any failed call
  local answer
  if answer="$(aws cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].StackStatus' --output text 2>&1)"; then
    echo "$answer"
  elif [[ "$answer" == *"does not exist"* ]]; then
    echo DELETE_COMPLETE
  else
    echo "$answer" >&2
    return 1
  fi
}

remove() {
  local stack="$1" status bucket attempt
  for attempt in 1 2 3 4; do
    status="$(status_of "$stack")"
    while [ "$status" = DELETE_IN_PROGRESS ]; do
      sleep 10
      status="$(status_of "$stack")"
    done
    [ "$status" != DELETE_COMPLETE ] || return 0
    [ "$attempt" != 4 ] || break
    # Again on every attempt: CloudFront can deliver an access log after the bucket was emptied.
    for bucket in $(aws cloudformation list-stack-resources --stack-name "$stack" --output text \
      --query "StackResourceSummaries[?ResourceType=='AWS::S3::Bucket' && ResourceStatus!='DELETE_COMPLETE'].PhysicalResourceId"); do
      aws s3 rm --recursive --only-show-errors "s3://$bucket"
    done
    aws cloudformation delete-stack --stack-name "$stack"
    sleep 10
  done
  echo "$stack 停在 $status。请在 CloudFormation 控制台查看原因，然后重新运行。" >&2
  exit 1
}

echo "删除 $STACK，约 10 分钟"
remove "$STACK"
echo "删除 $BUILDER"
remove "$BUILDER"

# Log groups that the services created by themselves, some of them while the stack was being deleted.
for prefix in /aws/bedrock-agentcore/runtimes/isolation_demo_ "/aws/lambda/$STACK-" "$STACK-" "$BUILDER-"; do
  for group in $(aws logs describe-log-groups --log-group-name-prefix "$prefix" --query 'logGroups[].logGroupName' --output text); do
    aws logs delete-log-group --log-group-name "$group"
  done
done
echo "完成。Kiro key 仍保存在 AgentCore Identity。不再需要时运行:"
echo "  aws bedrock-agentcore-control delete-api-key-credential-provider --name kiro-cli-key --region $AWS_REGION"
