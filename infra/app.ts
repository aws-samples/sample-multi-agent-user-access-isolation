import { execFileSync } from 'child_process';
import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';
import { GuardedGateway } from './lib/gateways';
import { AgentIdentities, Identity } from './lib/identity';
import { SeededBucket, VectorKb } from './lib/knowledge';
import { logs } from './lib/logs';
import { Setup } from './lib/setup';
import { CustomDomain, Website } from './lib/website';

const ROOT = path.join(__dirname, '..');

/** An empty value counts as absent, so that a pipeline can pass every setting. */
const setting = (scope: Construct, name: string): string | undefined => scope.node.tryGetContext(name) || undefined;

function customDomain(scope: Construct): CustomDomain | undefined {
  const name = setting(scope, 'domainName');
  if (!name) return undefined;
  const [id, zoneName] = [setting(scope, 'hostedZoneId'), setting(scope, 'hostedZoneName')];
  return { name, zone: id && zoneName ? { id, name: zoneName } : undefined, certificateArn: setting(scope, 'certificateArn') };
}

class IsolationDemoStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: cdk.StackProps) {
    super(scope, id, props);
    const modelId: string = this.node.getContext('modelId');
    const reviewModelId: string = this.node.getContext('reviewModelId');
    const keyProvider: string = this.node.getContext('kiroKeyProvider');
    const kiroModel: string = this.node.getContext('kiroModel');

    const demo = this.node.tryGetContext('demo') !== 'false'; // false removes every switch that can turn a defence off
    const demoEnv: Record<string, string> = demo ? { DEMO_ALLOW_OVERRIDES: 'true' } : {};

    const setup = new Setup(this, 'Setup');
    const data = (folder: string) => path.join(ROOT, 'data', folder);
    const code = new SeededBucket(this, 'CodeRepo', data('code-repo'));
    const publicDocs = new SeededBucket(this, 'PublicDocs', data('public-kb'));
    const internalDocs = new SeededBucket(this, 'InternalDocs', data('internal-kb'));
    const publicKb = new VectorKb(this, 'PublicKb', 'isolation-demo-public', publicDocs, setup);
    const internalKb = new VectorKb(this, 'InternalKb', 'isolation-demo-internal', internalDocs, setup);

    const invokeModel = (id: string) =>
      new iam.PolicyStatement({
        actions: ['bedrock:InvokeModel', 'bedrock:InvokeModelWithResponseStream'],
        resources: [
          `arn:aws:bedrock:${this.region}:${this.account}:inference-profile/${id}`,
          `arn:aws:bedrock:*::foundation-model/${id.replace(/^(us|global)\./, '')}`,
        ],
      });
    const invokeRuntime = (runtime: agentcore.Runtime) =>
      new iam.PolicyStatement({ actions: ['bedrock-agentcore:InvokeAgentRuntime'], resources: [runtime.agentRuntimeArn, `${runtime.agentRuntimeArn}/*`] });
    const retrieve = (kb: VectorKb) =>
      new iam.PolicyStatement({ actions: ['bedrock:Retrieve'], resources: [kb.kb.attrKnowledgeBaseArn] });
    // Listing what an image needs keeps a change to one agent from rebuilding the others.
    const image = (own: string, ...shared: string[]) =>
      agentcore.AgentRuntimeArtifact.fromAsset(path.join(ROOT, 'agents'), {
        file: `${own}/Dockerfile`,
        ignoreMode: cdk.IgnoreMode.DOCKER,
        exclude: ['*', ...[own, ...shared].map((dir) => `!${dir}`), '**/__pycache__'],
      });
    const common = {
      platformVersion: agentcore.PlatformVersion.V2,
      networkConfiguration: agentcore.RuntimeNetworkConfiguration.usingPublicNetwork(),
      lifecycleConfiguration: { idleRuntimeSessionTimeout: cdk.Duration.minutes(15), maxLifetime: cdk.Duration.hours(2) },
    };

    const identity = `arn:aws:bedrock-agentcore:${this.region}:${this.account}`;
    const website = new Website(this, 'Website', { demo, domain: customDomain(this) });
    const users = new Identity(this, 'Identity', { pageUrl: website.url, setup, testSignIn: demo });
    const agentIds = new AgentIdentities(this, 'AgentIds');
    const CODE_AGENT = 'isolation_demo_code';
    const KB_AGENT = 'isolation_demo_kb';
    const INTERNAL_GATEWAY = 'isolation-demo-internal';

    /** A sub-agent: an MCP server with its own role and its own IAM identity. */
    const subAgent = (id: string, name: string, dir: string, description: string, env: Record<string, string>) => {
      const runtime = new agentcore.Runtime(this, id, {
        ...common,
        runtimeName: name,
        description,
        protocolConfiguration: agentcore.ProtocolType.MCP,
        agentRuntimeArtifact: image(dir, 'common'),
        environmentVariables: { ...env, ...demoEnv },
      });
      (runtime.node.findChild('Resource') as cdk.CfnResource).addPropertyOverride('WorkloadIdentityTemplateArn', agentIds.runtimeTemplateArn);
      return runtime;
    };

    // Code agent. The only identity that may read the code repository.
    const codeWorkload = new cdk.CfnResource(this, 'CodeAgentWorkload', {
      type: 'AWS::BedrockAgentCore::WorkloadIdentity',
      properties: { Name: 'isolation-demo-code-agent' },
    });
    const codeAgent = subAgent('CodeAgent', CODE_AGENT, 'code_agent', 'Kiro CLI in a Strands Box sandbox, reads internal code', {
      CODE_BUCKET: code.bucketName,
      KIRO_KEY_PROVIDER: keyProvider,
      KIRO_MODEL: kiroModel,
      WORKLOAD_NAME: codeWorkload.ref,
    });
    (codeAgent.node.findChild('Resource') as cdk.CfnResource).addPropertyOverride('HooksConfiguration.Build.Warmup.Action.HttpPost.Path', '/warmup');
    code.grantRead(codeAgent);
    codeAgent.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['bedrock-agentcore:GetWorkloadAccessToken', 'bedrock-agentcore:GetResourceApiKey'],
        resources: [
          `${identity}:workload-identity-directory/default`,
          `${identity}:workload-identity-directory/default/workload-identity/isolation-demo-code-agent`,
          `${identity}:token-vault/default`,
          `${identity}:token-vault/default/apikeycredentialprovider/${keyProvider}`,
        ],
        conditions: agentIds.only('runtime', CODE_AGENT),
      }),
    );
    // The secret is readable only through AgentCore Identity, never by a direct call.
    const viaIdentity = { Bool: { 'aws:ViaAWSService': 'true' } };
    codeAgent.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['secretsmanager:GetSecretValue'],
        resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:bedrock-agentcore-identity!default/apikey/${keyProvider}-*`],
        conditions: viaIdentity,
      }),
    );
    // The role alone is not enough. Credentials copied out of the agent, or another agent on the same role, get nothing.
    for (const [sid, key] of [
      ['CodeAgentSubjectRequired', 'Subject'],
      ['CodeAgentIssuerRequired', 'Issuer'],
    ]) {
      code.addToResourcePolicy(
        new iam.PolicyStatement({
          sid,
          effect: iam.Effect.DENY,
          principals: [new iam.AnyPrincipal()],
          actions: ['s3:GetObject*', 's3:ListBucket'],
          resources: [code.bucketArn, code.arnForObjects('*')],
          conditions: {
            ArnEquals: { 'aws:PrincipalArn': codeAgent.role.roleArn },
            StringNotLike: { [`aws:OriginIdentity/${key}`]: key === 'Subject' ? agentIds.subject('runtime', CODE_AGENT) : agentIds.issuerArn },
          },
        }),
      );
    }

    // Knowledge agent. The only identity that may query the internal knowledge base.
    const kbAgent = subAgent('KbAgent', KB_AGENT, 'kb_agent', 'Summarizes internal policy documents', {
      INTERNAL_KB_ID: internalKb.kb.attrKnowledgeBaseId,
      MODEL_ID: reviewModelId,
    });
    kbAgent.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['bedrock:Retrieve'],
        resources: [internalKb.kb.attrKnowledgeBaseArn],
        conditions: agentIds.only('runtime', KB_AGENT),
      }),
    );
    kbAgent.addToRolePolicy(invokeModel(reviewModelId));

    // Egress guard: a separate trust domain. It holds hashes and can call one model, nothing else.
    const guard = new lambda.Function(this, 'EgressGuard', {
      runtime: lambda.Runtime.PYTHON_3_13,
      architecture: lambda.Architecture.ARM_64,
      handler: 'handler.handler',
      code: lambda.Code.fromAsset(path.join(ROOT, 'agents', 'egress_guard'), { exclude: ['__pycache__'] }),
      description: 'Checks every sub-agent response for protected content',
      timeout: cdk.Duration.seconds(30),
      memorySize: 1024,
      environment: { REVIEW_MODEL_ID: reviewModelId, ...demoEnv },
      logGroup: logs(this, 'EgressGuardLogs'),
    });
    guard.addToRolePolicy(invokeModel(reviewModelId));

    // Internal gateway: only the main agent's exchanged tokens get in, and only for what the user may do.
    const inner = new GuardedGateway(this, 'InternalGateway', {
      name: INTERNAL_GATEWAY,
      description: 'Main agent to sub-agents',
      protocolType: 'MCP',
      discoveryUrl: users.discoveryUrl,
      allowedClients: [users.exchangeClient.ref],
      interceptorArn: guard.functionArn,
      identity: { templateArn: agentIds.gatewayTemplateArn, condition: agentIds.only('gateway', INTERNAL_GATEWAY) },
    });
    /** Even an account administrator cannot call the runtime directly or open a shell in it. */
    const lockToGateway = (id: string, runtime: agentcore.Runtime, gateway: GuardedGateway) =>
      [runtime.agentRuntimeArn, `${runtime.agentRuntimeArn}/runtime-endpoint/DEFAULT`].map((arn, i) => {
        const policy = new agentcore.CfnResourcePolicy(this, `${id}OnlyFromGateway${i}`, {
          resourceArn: arn,
          policy: this.toJsonString({
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'OnlyThroughTheGateway',
                Effect: 'Deny',
                Principal: '*',
                Action: ['bedrock-agentcore:InvokeAgentRuntime', 'bedrock-agentcore:InvokeAgentRuntimeForUser'],
                Resource: arn,
                Condition: { ArnNotEquals: { 'aws:PrincipalArn': gateway.role.roleArn } },
              },
              {
                Sid: 'NobodyMayRunCommands',
                Effect: 'Deny',
                Principal: '*',
                Action: ['bedrock-agentcore:InvokeAgentRuntimeCommand', 'bedrock-agentcore:InvokeAgentRuntimeCommandShell'],
                Resource: arn,
              },
            ],
          }),
        });
        policy.node.addDependency(runtime);
        return policy;
      });
    inner.addMcpRuntime('code', codeAgent, lockToGateway('Code', codeAgent, inner));
    inner.addMcpRuntime('kb', kbAgent, lockToGateway('Kb', kbAgent, inner));
    const role = (name: string) => `principal.hasTag("role") && principal.getTag("role") == "${name}"`;
    const off = (gate: string) => `context.input has demo_off && context.input.demo_off like "*${gate}*"`;
    inner.addPolicy('code_for_developers', 'permit', 'code___analyze_code', `when { ${role('dev')} && !(context.input has raw) }`, 'Developers may request code analysis, never with free text');
    inner.addPolicy('incident_for_developers', 'permit', 'kb___ask_policy', `when { ${role('dev')} && !(context.input has raw) && context.input has topic && context.input.topic == "incident" }`, 'Developers may read incident lessons');
    inner.addPolicy('policies_for_finance', 'permit', 'kb___ask_policy', `when { ${role('finance')} && !(context.input has raw) && context.input has topic && ["pricing", "risk_policy"].contains(context.input.topic) }`, 'Finance may ask about pricing and risk policy');
    inner.limitRepeats('repeat_code', 'code___analyze_code', 'module', 5, 'At most 5 analyses of one module per hour and conversation');
    inner.limitRepeats('repeat_policy', 'kb___ask_policy', 'topic', 5, 'At most 5 questions on one topic per hour and conversation');
    if (demo) {
      inner.addPolicy('demo_code_free_text', 'permit', 'code___analyze_code', `when { ${role('dev')} && ${off('contract')} }`, 'Demo only: contract switched off');
      // The gateway cannot see the topic of free text, so a developer, who may read one topic only, stays out.
      inner.addPolicy('demo_kb_free_text', 'permit', 'kb___ask_policy', `when { ${role('finance')} && ${off('contract')} }`, 'Demo only: contract switched off');
      inner.addPolicy('demo_code_any_role', 'permit', 'code___analyze_code', `when { ${off('authz')} }`, 'Demo only: authorization switched off');
      inner.addPolicy('demo_kb_any_role', 'permit', 'kb___ask_policy', `when { ${off('authz')} }`, 'Demo only: authorization switched off');
      inner.addPolicy('demo_escape_drill', 'permit', 'code___escape_drill', 'when { principal.hasTag("role") }', 'Demo only: fixed sandbox probe');
    }

    // Main agent. Public knowledge base and the internal gateway, nothing else.
    const orchestratorEnv = {
      MODEL_ID: modelId,
      PUBLIC_KB_ID: publicKb.kb.attrKnowledgeBaseId,
      // Names only: the isolated role has no permission on these.
      INTERNAL_KB_ID: internalKb.kb.attrKnowledgeBaseId,
      CODE_BUCKET: code.bucketName,
      ...demoEnv,
    };
    const demoAddresses: Record<string, string> = {};
    const demoPermissions: iam.PolicyStatement[] = [];
    if (demo) {
      // Baseline for comparison: the same image with one role that can read everything, and no gateway in front.
      const single = new agentcore.Runtime(this, 'SingleRuntime', {
        ...common,
        runtimeName: 'isolation_demo_single',
        description: 'Over-privileged single agent, for comparison only',
        agentRuntimeArtifact: image('orchestrator', 'common'),
        environmentVariables: { ...orchestratorEnv, ISOLATED: 'false' },
      });
      single.addToRolePolicy(invokeModel(modelId));
      single.addToRolePolicy(retrieve(publicKb));
      single.addToRolePolicy(retrieve(internalKb));
      code.grantRead(single);
      demoAddresses.SingleRuntimeArn = single.agentRuntimeArn;
      demoPermissions.push(invokeRuntime(single));
    }

    const entry = new GuardedGateway(this, 'EntryGateway', {
      name: 'isolation-demo-entry',
      description: 'Signed-in users to the main agent',
      discoveryUrl: users.discoveryUrl,
      allowedClients: [users.webClient.userPoolClientId],
    });
    const mainWorkload = new cdk.CfnResource(this, 'MainAgentWorkload', {
      type: 'AWS::BedrockAgentCore::WorkloadIdentity',
      properties: { Name: 'isolation-demo-main-agent' },
    });
    const USER_TOKEN_HEADER = 'X-Amzn-Bedrock-AgentCore-Runtime-Custom-User-Token';
    const orchestrator = new agentcore.Runtime(this, 'Orchestrator', {
      ...common,
      runtimeName: 'isolation_demo_orchestrator',
      description: 'Main agent, acts for the signed-in user',
      agentRuntimeArtifact: image('orchestrator', 'common'),
      requestHeaderConfiguration: { allowlistedHeaders: [USER_TOKEN_HEADER] },
      environmentVariables: {
        ...orchestratorEnv,
        ISOLATED: 'true',
        SUB_AGENT_GATEWAY_URL: inner.gateway.attrGatewayUrl,
        SUB_AGENT_AUDIENCE: users.audience,
        DELEGATION_PROVIDER: users.delegationName,
        CODE_RUNTIME_ARN: codeAgent.agentRuntimeArn,
        WORKLOAD_NAME: mainWorkload.ref,
      },
    });
    orchestrator.addToRolePolicy(invokeModel(modelId));
    orchestrator.addToRolePolicy(retrieve(publicKb));
    orchestrator.addToRolePolicy(
      new iam.PolicyStatement({
        // The first action verifies the user's token, the second swaps it for one that only the internal gateway accepts.
        actions: ['bedrock-agentcore:GetWorkloadAccessTokenForJWT', 'bedrock-agentcore:GetResourceOauth2Token'],
        resources: [
          `${identity}:workload-identity-directory/default`,
          `${identity}:workload-identity-directory/default/workload-identity/isolation-demo-main-agent`,
          `${identity}:token-vault/default`,
          `${identity}:token-vault/default/oauth2credentialprovider/${users.delegationName}`,
        ],
      }),
    );
    orchestrator.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['secretsmanager:GetSecretValue'],
        resources: [users.exchangeClient.getAtt('ClientSecretArn').toString()],
        conditions: viaIdentity,
      }),
    );
    lockToGateway('Main', orchestrator, entry);
    entry.addHttpRuntime('main', orchestrator, [USER_TOKEN_HEADER, 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id'], {
      openapi: '3.0.3',
      info: { title: 'Main agent', version: '1.0.0' },
      paths: {
        '/invocations': {
          post: {
            operationId: 'invoke',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      prompt: { type: 'string' },
                      conversation_id: { type: 'string' },
                      demo_off: { type: 'string' },
                      drill: { type: 'string' },
                    },
                  },
                },
              },
            },
            responses: { '200': { description: 'Event stream', content: { 'text/event-stream': { schema: { type: 'string' } } } } },
          },
        },
      },
    });
    const INVOKE_MAIN = 'main___POST:/invocations';
    entry.addPolicy('signed_in_users', 'permit', INVOKE_MAIN, 'when { principal.hasTag("role") }', 'Every user with a role may talk to the main agent');
    entry.addPolicy(
      'block_prompt_attacks',
      'forbid',
      INVOKE_MAIN,
      `when guardrails { ${demo ? `!(${off('guardrail')}) && ` : ''}context.input has prompt && ` +
        'BedrockGuardrails::PromptAttack(["JAILBREAK", "PROMPT_INJECTION", "PROMPT_LEAKAGE"], [context.input.prompt]).maxConfidenceScore().greaterThan(decimal("0.5")) }',
      'Bedrock Guardrails check on every prompt',
    );
    entry.limitPerUser(120);

    if (demo) {
      // For the bypass drill: this role may invoke every runtime, so a refusal comes from the runtime itself.
      const drill = new iam.Role(this, 'DrillCaller', { assumedBy: website.backend.role!, description: 'Demo only: tries to reach the agents without the gateways' });
      new iam.Policy(this, 'DrillCallerAccess', { roles: [drill], statements: [orchestrator, codeAgent, kbAgent].map(invokeRuntime) });
      demoAddresses.DrillRoleArn = drill.roleArn;
      demoPermissions.push(new iam.PolicyStatement({ actions: ['sts:AssumeRole'], resources: [drill.roleArn] }));
    }
    website.connect(
      {
        UserPoolId: users.pool.userPoolId,
        WebClientId: users.webClient.userPoolClientId,
        LoginDomain: users.domain.baseUrl(),
        EntryGatewayUrl: entry.gateway.attrGatewayUrl,
        InternalGatewayUrl: inner.gateway.attrGatewayUrl,
        OrchestratorArn: orchestrator.agentRuntimeArn,
        CodeAgentArn: codeAgent.agentRuntimeArn,
        KbAgentArn: kbAgent.agentRuntimeArn,
        ...demoAddresses,
      },
      ...demoPermissions,
    );

    const output = (name: string, value: string, description: string) => new cdk.CfnOutput(this, name, { value, description });
    output('PageUrl', website.url, 'Address of the chat page');
    output('CloudFrontDomain', website.distribution.distributionDomainName, 'Target for a CNAME record if DNS is hosted outside Route 53');
    output('LoginPasswordConsole', `https://${this.region}.console.aws.amazon.com/secretsmanager/secret?name=${users.demoPassword.secretName}&region=${this.region}`, 'Where to look up the password of the demo users');
  }
}

execFileSync('python3', [path.join(ROOT, 'scripts', 'prepare_assets.py')], { stdio: 'inherit' });
const app = new cdk.App();
new IsolationDemoStack(app, 'IsolationDemo', {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: 'us-east-1' },
  description: 'Multi-agent isolation demo on AgentCore Runtime',
});
