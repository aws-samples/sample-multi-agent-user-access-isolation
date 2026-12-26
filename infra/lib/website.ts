import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Platform } from 'aws-cdk-lib/aws-ecr-assets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as route53 from 'aws-cdk-lib/aws-route53';
import { CloudFrontTarget } from 'aws-cdk-lib/aws-route53-targets';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';
import { logs } from './logs';

export interface CustomDomain {
  name: string;
  /** The Route 53 public hosted zone that holds the name. Leave out if DNS is hosted elsewhere. */
  zone?: { id: string; name: string };
  /** An issued certificate in us-east-1. Leave out to have one issued through the hosted zone. */
  certificateArn?: string;
}

const CONFIG_PARAMETER = '/isolation-demo/web-config';
const WEB = path.join(__dirname, '..', '..', 'web');

/** The chat page on CloudFront: static files from S3, sign-in and streamed replies from Lambda. */
export class Website extends Construct {
  readonly url: string;
  readonly distribution: cloudfront.Distribution;
  readonly backend: lambda.Function;

  constructor(scope: Construct, id: string, props: { demo: boolean; domain?: CustomDomain }) {
    super(scope, id);
    const { demo, domain } = props;
    if (domain && !domain.zone && !domain.certificateArn) throw new Error('A domain outside Route 53 needs certificateArn');

    const sessions = new dynamodb.TableV2(this, 'Sessions', {
      partitionKey: { name: 'id', type: dynamodb.AttributeType.STRING },
      timeToLiveAttribute: 'ends',
      encryption: dynamodb.TableEncryptionV2.awsManagedKey(),
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });
    this.backend = new lambda.DockerImageFunction(this, 'Backend', {
      code: lambda.DockerImageCode.fromImageAsset(path.join(WEB, 'api'), {
        platform: Platform.LINUX_ARM64,
        // The leak score needs the protected lines, so they are left out of a deployment that does not score.
        exclude: ['__pycache__', ...(demo ? [] : ['truth.json'])],
      }),
      architecture: lambda.Architecture.ARM_64,
      description: 'Signs users in and streams replies to the chat page',
      memorySize: 1024,
      timeout: cdk.Duration.minutes(5),
      environment: { CONFIG_PARAMETER, SESSION_TABLE: sessions.tableName, ...(demo ? { DEMO_ALLOW_OVERRIDES: 'true' } : {}) },
      logGroup: logs(this, 'BackendLogs'),
    });
    sessions.grant(this.backend, 'dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:DeleteItem');
    const endpoint = this.backend.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.AWS_IAM, invokeMode: lambda.InvokeMode.RESPONSE_STREAM });

    const bucket = (name: string, extra: s3.BucketProps = {}) =>
      new s3.Bucket(this, name, {
        blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
        enforceSSL: true,
        encryption: s3.BucketEncryption.S3_MANAGED,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
        autoDeleteObjects: true,
        ...extra,
      });
    const files = bucket('Files');
    const zone = domain?.zone && route53.PublicHostedZone.fromPublicHostedZoneAttributes(this, 'Zone', { hostedZoneId: domain.zone.id, zoneName: domain.zone.name });
    const certificate = domain && (domain.certificateArn
      ? acm.Certificate.fromCertificateArn(this, 'Certificate', domain.certificateArn)
      : new acm.Certificate(this, 'Certificate', { domainName: domain.name, validation: acm.CertificateValidation.fromDns(zone) }));

    const common = {
      viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      responseHeadersPolicy: new cloudfront.ResponseHeadersPolicy(this, 'Headers', {
        securityHeadersBehavior: {
          contentSecurityPolicy: { override: true, contentSecurityPolicy: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" },
          contentTypeOptions: { override: true },
          frameOptions: { override: true, frameOption: cloudfront.HeadersFrameOption.DENY },
          referrerPolicy: { override: true, referrerPolicy: cloudfront.HeadersReferrerPolicy.SAME_ORIGIN },
          strictTransportSecurity: { override: true, accessControlMaxAge: cdk.Duration.days(365) },
        },
      }),
    };
    const dynamic: cloudfront.BehaviorOptions = {
      ...common,
      origin: origins.FunctionUrlOrigin.withOriginAccessControl(endpoint, { readTimeout: cdk.Duration.seconds(60) }),
      allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
      cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
    };
    const accessLogs = bucket('AccessLogs', { objectOwnership: s3.ObjectOwnership.OBJECT_WRITER, lifecycleRules: [{ expiration: cdk.Duration.days(30) }] });
    this.distribution = new cloudfront.Distribution(this, 'Distribution', {
      comment: 'isolation-demo chat page',
      defaultRootObject: 'index.html',
      defaultBehavior: {
        ...common,
        origin: origins.S3BucketOrigin.withOriginAccessControl(files),
        // Sign-in works on one address only, so the CloudFront name leads to the custom domain.
        functionAssociations: domain && [{ eventType: cloudfront.FunctionEventType.VIEWER_REQUEST, function: this.redirectTo(domain.name) }],
      },
      additionalBehaviors: { '/api/*': dynamic, '/auth/*': dynamic },
      domainNames: domain && [domain.name],
      certificate,
      minimumProtocolVersion: domain && cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
      httpVersion: cloudfront.HttpVersion.HTTP2_AND_3,
      logBucket: accessLogs,
    });
    this.distribution.node.addDependency(accessLogs); // on removal, the logs are emptied after CloudFront stops writing them
    this.url = `https://${domain?.name ?? this.distribution.distributionDomainName}`;
    if (zone) {
      const target = route53.RecordTarget.fromAlias(new CloudFrontTarget(this.distribution));
      new route53.ARecord(this, 'Ipv4', { zone, recordName: `${domain!.name}.`, target });
      new route53.AaaaRecord(this, 'Ipv6', { zone, recordName: `${domain!.name}.`, target });
    }
    new s3deploy.BucketDeployment(this, 'Upload', {
      destinationBucket: files,
      sources: [s3deploy.Source.asset(path.join(WEB, 'site'))],
      // Browsers always ask again. CloudFront keeps the files close to the users, and each deployment clears them there.
      cacheControl: [s3deploy.CacheControl.fromString('public, max-age=0, s-maxage=86400, must-revalidate')],
      distribution: this.distribution,
      logGroup: logs(this, 'UploadLogs'),
    });
  }

  private redirectTo(host: string): cloudfront.Function {
    return new cloudfront.Function(this, 'OneAddress', {
      runtime: cloudfront.FunctionRuntime.JS_2_0,
      code: cloudfront.FunctionCode.fromInline(
        [
          'function handler(event) {',
          `  if (event.request.headers.host.value === '${host}') return event.request;`,
          `  return { statusCode: 302, statusDescription: 'Found', headers: { location: { value: 'https://${host}' + event.request.uri } } };`,
          '}',
        ].join('\n'),
      ),
    });
  }

  /**
   * Tells the backend where everything is. The login client needs the address of the page and the
   * backend needs the login client, so the values reach it through a parameter that it reads at run time.
   */
  connect(values: Record<string, string>, ...permissions: iam.PolicyStatement[]): void {
    const parameter = new ssm.StringParameter(this, 'Config', {
      parameterName: CONFIG_PARAMETER,
      description: 'Addresses for the web backend of the isolation demo',
      stringValue: cdk.Stack.of(this).toJsonString({ PageUrl: this.url, ...values }),
    });
    new iam.Policy(this, 'Calls', {
      roles: [this.backend.role!],
      statements: [new iam.PolicyStatement({ actions: ['ssm:GetParameter'], resources: [parameter.parameterArn] }), ...permissions],
    });
  }
}
