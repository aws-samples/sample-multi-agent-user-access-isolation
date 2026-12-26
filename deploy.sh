#!/usr/bin/env bash
# Deploys the whole solution into us-east-1 of the current AWS account.
# Images are built in CodeBuild, so this machine needs only the AWS CLI v2 and zip.
set -euo pipefail
cd "$(dirname "$0")"
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
BUILDER=isolation-demo-builder STACK=IsolationDemo KEY_PROVIDER=kiro-cli-key

usage() {
  cat <<'TEXT'
用法: ./deploy.sh [选项]

  --domain NAME            用自己的域名打开页面，例如 demo.example.com
                           域名在本账户的 Route 53 里时，证书和解析记录自动创建
  --certificate-arn ARN    域名的 DNS 不在本账户时必填，us-east-1 的 ACM 证书
  --no-domain              去掉之前设置的域名，改回 CloudFront 地址
  --demo-switches on|off   off 会去掉单 Agent 对照组、演练和所有关闭防护的开关（默认 on）
  -h, --help               显示帮助

再次运行就是更新。没有给出的选项沿用上一次的值。
TEXT
}
say() { printf '\n== %s\n' "$*"; }
die() { printf '\n错误: %s\n' "$*" >&2; exit 1; }

DOMAIN="" CERTIFICATE="" NO_DOMAIN="" SWITCHES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; [ -n "$DOMAIN" ] || die "--domain 需要一个域名"; shift 2 ;;
    --certificate-arn) CERTIFICATE="${2:-}"; [ -n "$CERTIFICATE" ] || die "--certificate-arn 需要一个 ARN"; shift 2 ;;
    --no-domain) NO_DOMAIN=1; shift ;;
    --demo-switches) case "${2:-}" in on) SWITCHES=true ;; off) SWITCHES=false ;; *) die "--demo-switches 只能是 on 或 off" ;; esac; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "不认识的选项 $1" ;;
  esac
done
[ -z "$NO_DOMAIN" ] || [ -z "$DOMAIN$CERTIFICATE" ] || die "--no-domain 不能和 --domain 或 --certificate-arn 一起用"
[ -z "$CERTIFICATE" ] || [ -n "$DOMAIN" ] || die "--certificate-arn 要和 --domain 一起用"
[ -z "$CERTIFICATE" ] || [[ "$CERTIFICATE" =~ ^arn:aws:acm:us-east-1:[0-9]{12}:certificate/[0-9a-f-]+$ ]] || die "CloudFront 只能用 us-east-1 的 ACM 证书"
DOMAIN="$(printf %s "$DOMAIN" | tr '[:upper:]' '[:lower:]')"
[ -z "$DOMAIN" ] || [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || die "域名格式不对: $DOMAIN"

say "检查环境"
command -v aws > /dev/null || die "没有找到 AWS CLI。请安装 v2，或在 AWS CloudShell 里运行。"
command -v zip > /dev/null || die "没有找到 zip。"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)" || die "AWS 凭证不可用。请先登录，例如 aws login。"
echo "账户 $ACCOUNT，区域 $AWS_REGION"
for model in $(grep -E '"(modelId|reviewModelId)"' infra/cdk.json | sed -E 's/.*: *"((us|global)\.)?([^"]+)".*/\3/' | sort -u) amazon.titan-embed-text-v2:0; do
  state="$(aws bedrock get-foundation-model-availability --model-id "$model" --query '[agreementAvailability.status,authorizationStatus]' --output text)"
  [ "$state" = "AVAILABLE	AUTHORIZED" ] || die "这个账户还不能用模型 $model（$state）。请在 Bedrock 控制台的模型目录里打开它，按提示完成首次使用登记。"
done
echo "Bedrock 模型可用"

if ! found="$(aws bedrock-agentcore-control get-api-key-credential-provider --name "$KEY_PROVIDER" --query name --output text 2>&1)"; then
  [[ "$found" != *nvalid\ choice* ]] || die "AWS CLI 版本太旧，没有 AgentCore 命令。请升级到最新的 v2。"
  [[ "$found" == *ResourceNotFound* ]] || die "$found"
  echo "代码 Agent 需要 Kiro API key。在 https://app.kiro.dev 的 API Keys 页面创建（需要 Kiro Pro 或更高订阅）。"
  [ -t 0 ] || die "没有找到 $KEY_PROVIDER。请在终端里运行一次本脚本来输入 key。"
  read -rsp "粘贴 key（不会显示）: " key; echo
  [[ "$key" =~ ^ksk_[A-Za-z0-9_-]+$ ]] || die "这不像 Kiro API key，应以 ksk_ 开头。"
  # Through standard input, because arguments are visible to other processes.
  printf '{"name":"%s","apiKey":"%s"}' "$KEY_PROVIDER" "$key" | aws bedrock-agentcore-control create-api-key-credential-provider --cli-input-json file:///dev/stdin > /dev/null
  unset key
fi
echo "Kiro key 已保存在 AgentCore Identity（$KEY_PROVIDER）"

PARAMETERS=()
[ -z "$SWITCHES" ] || PARAMETERS+=("DemoSwitches=$SWITCHES")
[ -z "$NO_DOMAIN" ] || PARAMETERS+=("DomainName=" "HostedZoneId=" "HostedZoneName=" "CertificateArn=")
if [ -n "$DOMAIN" ]; then
  # The longest public zone that contains the name.
  read -r ZONE_ID ZONE_NAME < <(aws route53 list-hosted-zones --query 'HostedZones[?Config.PrivateZone==`false`].[Id,Name]' --output text |
    awk -v d=".$DOMAIN." '{ n = "." $2; if (substr(d, length(d) - length(n) + 1) == n && length(n) > best) { best = length(n); id = $1; name = $2 } } END { print id, name }') || true
  ZONE_ID="${ZONE_ID##*/}" ZONE_NAME="${ZONE_NAME%.}"
  if [ -n "$ZONE_ID" ]; then
    echo "域名 $DOMAIN 在托管区 $ZONE_NAME（$ZONE_ID）"
    current="$(aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='PageUrl'].OutputValue" --output text 2> /dev/null || true)"
    if [ "$current" != "https://$DOMAIN" ]; then
      taken="$(aws route53 list-resource-record-sets --hosted-zone-id "$ZONE_ID" --query "ResourceRecordSets[?Name=='$DOMAIN.' && (Type=='A' || Type=='AAAA' || Type=='CNAME')].Type" --output text)"
      [ -z "$taken" ] || die "$DOMAIN 已经有 $taken 记录。请换一个名字，或者先自行删除那条记录。"
    fi
  elif [ -z "$CERTIFICATE" ]; then
    die "本账户的 Route 53 里没有包含 $DOMAIN 的公有托管区。DNS 在别处时，请加上 --certificate-arn。"
  fi
  PARAMETERS+=("DomainName=$DOMAIN" "HostedZoneId=$ZONE_ID" "HostedZoneName=$ZONE_NAME" "CertificateArn=$CERTIFICATE")
fi

say "准备构建环境（CodeBuild）"
aws cloudformation deploy --stack-name "$BUILDER" --template-file infra/builder.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
  ${PARAMETERS[@]+--parameter-overrides "${PARAMETERS[@]}"}
output() { aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text; }
BUCKET="$(output "$BUILDER" SourceBucket)" PROJECT="$(output "$BUILDER" Project)" LOGS="$(output "$BUILDER" LogGroup)"

say "上传源代码"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
zip -qr "$WORK/source.zip" agents data infra scripts web -x '*/node_modules/*' '*/cdk.out/*' '*/__pycache__/*' '*.pyc' '*/.DS_Store'
aws s3 cp --only-show-errors "$WORK/source.zip" "s3://$BUCKET/source.zip"

say "构建镜像并部署，首次约 12 分钟"
BUILD="$(aws codebuild start-build --project-name "$PROJECT" --query build.id --output text)" || die "构建没有启动。可能已有一次部署正在运行，等它结束后再试。"
echo "日志: https://$AWS_REGION.console.aws.amazon.com/codesuite/codebuild/$ACCOUNT/projects/$PROJECT/build/${BUILD/:/%3A}/log"
echo "中断本脚本不影响部署，它会在 AWS 上继续，进度看上面的日志。"
started=$SECONDS shown=""
while :; do
  read -r status phase < <(aws codebuild batch-get-builds --ids "$BUILD" --query 'builds[0].[buildStatus,currentPhase]' --output text) || die "查询不到构建状态，但部署仍在 AWS 上继续，进度看上面的日志。"
  if [ "$phase" != "$shown" ]; then printf '%3d 分 %02d 秒  %s\n' $(((SECONDS - started) / 60)) $(((SECONDS - started) % 60)) "$phase"; shown="$phase"; fi
  [ "$status" = IN_PROGRESS ] || break
  sleep 10
done
if [ "$status" != SUCCEEDED ]; then
  aws logs tail "$LOGS" --log-stream-names "${BUILD#*:}" --since 2h --format short | tail -40
  die "部署失败（$status）。上面是最后的日志。修正后可以直接重新运行。"
fi

say "完成"
echo "页面:     $(output "$STACK" PageUrl)"
echo "登录:     用户 customer、dev 或 finance，三个用户共用一个密码"
echo "查看密码: $(output "$STACK" LoginPasswordConsole)"
if [ -n "$CERTIFICATE" ] && [ -z "$ZONE_ID" ]; then echo "还差一步: 在你的 DNS 里把 $DOMAIN 的 CNAME 指向 $(output "$STACK" CloudFrontDomain)"; fi
