import * as cdk from 'aws-cdk-lib';
import * as bedrock from 'aws-cdk-lib/aws-bedrock';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import * as s3vectors from 'aws-cdk-lib/aws-s3vectors';
import { Construct } from 'constructs';
import { Setup } from './setup';

const EMBED_MODEL = 'amazon.titan-embed-text-v2:0';

/** Private bucket seeded from a local folder. */
export class SeededBucket extends s3.Bucket {
  readonly seed: s3deploy.BucketDeployment;
  constructor(scope: Construct, id: string, readonly folder: string) {
    super(scope, id, {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });
    this.seed = new s3deploy.BucketDeployment(this, 'Seed', {
      destinationBucket: this,
      sources: [s3deploy.Source.asset(folder)],
    });
  }
}

/** Bedrock knowledge base on S3 Vectors. Loaded on every deployment that changes its documents. */
export class VectorKb extends Construct {
  readonly kb: bedrock.CfnKnowledgeBase;
  constructor(scope: Construct, id: string, name: string, docs: SeededBucket, setup: Setup) {
    super(scope, id);
    const stack = cdk.Stack.of(this);
    const vectors = new s3vectors.CfnVectorBucket(this, 'Vectors');
    const index = new s3vectors.CfnIndex(this, 'Index', {
      vectorBucketArn: vectors.attrVectorBucketArn,
      dataType: 'float32',
      dimension: 1024,
      distanceMetric: 'cosine',
      metadataConfiguration: { nonFilterableMetadataKeys: ['AMAZON_BEDROCK_TEXT', 'AMAZON_BEDROCK_METADATA'] },
    });
    const role = new iam.Role(this, 'Role', {
      assumedBy: new iam.ServicePrincipal('bedrock.amazonaws.com', {
        conditions: { StringEquals: { 'aws:SourceAccount': stack.account } },
      }),
    });
    const embedArn = `arn:aws:bedrock:${stack.region}::foundation-model/${EMBED_MODEL}`;
    const grants = [
      docs.grantRead(role),
      iam.Grant.addToPrincipal({ grantee: role, actions: ['bedrock:InvokeModel'], resourceArns: [embedArn] }),
      iam.Grant.addToPrincipal({
        grantee: role,
        actions: ['s3vectors:GetIndex', 's3vectors:QueryVectors', 's3vectors:PutVectors', 's3vectors:GetVectors', 's3vectors:DeleteVectors'],
        resourceArns: [index.attrIndexArn],
      }),
    ];
    this.kb = new bedrock.CfnKnowledgeBase(this, 'Kb', {
      name,
      roleArn: role.roleArn,
      knowledgeBaseConfiguration: { type: 'VECTOR', vectorKnowledgeBaseConfiguration: { embeddingModelArn: embedArn } },
      storageConfiguration: { type: 'S3_VECTORS', s3VectorsConfiguration: { indexArn: index.attrIndexArn } },
    });
    grants.forEach((g) => g.applyBefore(this.kb));
    const source = new bedrock.CfnDataSource(this, 'Docs', {
      knowledgeBaseId: this.kb.attrKnowledgeBaseId,
      name: 'docs',
      dataDeletionPolicy: 'RETAIN',
      dataSourceConfiguration: { type: 'S3', s3Configuration: { bucketArn: docs.bucketArn } },
    });
    source.node.addDependency(docs.seed);
    setup.run(this, 'Load', {
      Task: 'ingest',
      KnowledgeBaseId: this.kb.attrKnowledgeBaseId,
      DataSourceId: source.attrDataSourceId,
      Documents: cdk.FileSystem.fingerprint(docs.folder),
    }, new iam.PolicyStatement({ actions: ['bedrock:StartIngestionJob', 'bedrock:GetIngestionJob'], resources: [this.kb.attrKnowledgeBaseArn] }));
  }
}
