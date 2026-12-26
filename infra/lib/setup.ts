import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Provider } from 'aws-cdk-lib/custom-resources';
import { Construct } from 'constructs';
import { logs } from './logs';

/** Steps that CloudFormation has no resource for. They run inside the deployment, so no script has to follow it. */
export class Setup extends Construct {
  private readonly fn: lambda.Function;
  private readonly provider: Provider;
  constructor(scope: Construct, id: string) {
    super(scope, id);
    this.fn = new lambda.Function(this, 'Function', {
      runtime: lambda.Runtime.PYTHON_3_13,
      architecture: lambda.Architecture.ARM_64,
      handler: 'handler.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'setup'), { exclude: ['__pycache__'] }),
      description: 'Loads the knowledge bases and sets the demo password during deployment',
      timeout: cdk.Duration.minutes(14),
      logGroup: logs(this, 'Logs'),
    });
    this.provider = new Provider(this, 'Provider', { onEventHandler: this.fn, logGroup: logs(this, 'ProviderLogs') });
  }

  /** Runs once per change of the properties. The permission belongs to the step and exists before it runs. */
  run(scope: Construct, id: string, properties: Record<string, unknown>, ...permissions: iam.PolicyStatement[]): cdk.CustomResource {
    const policy = new iam.Policy(scope, `${id}Access`, { roles: [this.fn.role!], statements: permissions });
    const step = new cdk.CustomResource(scope, id, { serviceToken: this.provider.serviceToken, properties });
    step.node.addDependency(policy);
    return step;
  }
}
