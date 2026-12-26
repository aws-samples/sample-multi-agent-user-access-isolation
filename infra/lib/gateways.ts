import * as cdk from 'aws-cdk-lib';
import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';

export interface GuardedGatewayProps {
  name: string;
  description: string;
  discoveryUrl: string;
  allowedClients: string[];
  /** Leave out for a gateway that forwards plain HTTP to a runtime. */
  protocolType?: 'MCP';
  interceptorArn?: string;
  /** IAM for agents: the template that gives the gateway its own identity, and the condition that matches it. */
  identity?: { templateArn: string; condition: Record<string, Record<string, string>> };
}

/** A gateway with its own service role and policy engine. Without a permit, nothing gets through. */
export class GuardedGateway extends Construct {
  readonly gateway: agentcore.CfnGateway;
  readonly role: iam.Role;
  private readonly engine: agentcore.CfnPolicyEngine;
  private readonly policies: agentcore.CfnPolicy[] = [];
  private readonly targets: agentcore.CfnGatewayTarget[] = [];
  private sessionAccess?: iam.Policy;

  constructor(scope: Construct, id: string, private readonly props: GuardedGatewayProps) {
    super(scope, id);
    const stack = cdk.Stack.of(this);
    const arn = (resource: string) => `arn:aws:bedrock-agentcore:${stack.region}:${stack.account}:${resource}`;
    this.role = new iam.Role(this, 'Role', {
      assumedBy: new iam.ServicePrincipal('bedrock-agentcore.amazonaws.com', {
        conditions: {
          StringEquals: { 'aws:SourceAccount': stack.account },
          ArnLike: { 'aws:SourceArn': arn(`gateway/${props.name}-*`) },
        },
      }),
    });
    this.engine = new agentcore.CfnPolicyEngine(this, 'Engine', { name: props.name.replace(/-/g, '_') });
    const base = new iam.Policy(this, 'Base', {
      roles: [this.role],
      statements: [
        new iam.PolicyStatement({
          actions: ['bedrock-agentcore:GetPolicyEngine', 'bedrock-agentcore:AuthorizeAction', 'bedrock-agentcore:PartiallyAuthorizeActions'],
          resources: [this.engine.attrPolicyEngineArn, arn(`gateway/${props.name}-*`)],
        }),
        new iam.PolicyStatement({ actions: ['bedrock:InvokeGuardrailChecks'], resources: ['*'] }),
        ...(props.interceptorArn ? [new iam.PolicyStatement({ actions: ['lambda:InvokeFunction'], resources: [props.interceptorArn] })] : []),
      ],
    });
    this.gateway = new agentcore.CfnGateway(this, 'Gateway', {
      name: props.name,
      description: props.description,
      roleArn: this.role.roleArn,
      protocolType: props.protocolType,
      // A session belongs to one user and keeps the sub-agents' microVMs warm between that user's questions.
      protocolConfiguration: props.protocolType && {
        mcp: { supportedVersions: ['2025-11-25'], sessionConfiguration: { sessionTimeoutInSeconds: 3600 } },
      },
      authorizerType: 'CUSTOM_JWT',
      authorizerConfiguration: { customJwtAuthorizer: { discoveryUrl: props.discoveryUrl, allowedClients: props.allowedClients } },
      policyEngineConfiguration: { arn: this.engine.attrPolicyEngineArn, mode: 'ENFORCE' },
      interceptorConfigurations: props.interceptorArn
        ? [
            {
              interceptor: { lambda: { arn: props.interceptorArn } },
              interceptionPoints: ['RESPONSE'],
              inputConfiguration: { passRequestHeaders: false },
            },
          ]
        : undefined,
    });
    if (props.identity) this.gateway.addPropertyOverride('WorkloadIdentityTemplateArn', props.identity.templateArn);
    this.gateway.node.addDependency(base);
  }

  /** The gateway's role may call the runtime before the target exists, because creating an MCP target lists its tools. */
  private allowInvoke(id: string, runtime: agentcore.Runtime): iam.Policy {
    return new iam.Policy(this, `Invoke-${id}`, {
      roles: [this.role],
      statements: [
        new iam.PolicyStatement({
          actions: ['bedrock-agentcore:InvokeAgentRuntime'],
          resources: [runtime.agentRuntimeArn, `${runtime.agentRuntimeArn}/*`],
        }),
      ],
    });
  }

  addMcpRuntime(name: string, runtime: agentcore.Runtime, after: Construct[]): void {
    const { region, account } = cdk.Stack.of(this);
    const encodedArn = `arn%3Aaws%3Abedrock-agentcore%3A${region}%3A${account}%3Aruntime%2F${runtime.agentRuntimeId}`;
    const target = new agentcore.CfnGatewayTarget(this, `Target-${name}`, {
      gatewayIdentifier: this.gateway.attrGatewayIdentifier,
      name,
      targetConfiguration: {
        mcp: { mcpServer: { endpoint: `https://bedrock-agentcore.${region}.amazonaws.com/runtimes/${encodedArn}/invocations?qualifier=DEFAULT` } },
      },
      credentialProviderConfigurations: [
        { credentialProviderType: 'GATEWAY_IAM_ROLE', credentialProvider: { iamCredentialProvider: { service: 'bedrock-agentcore', region } } },
      ],
    });
    target.node.addDependency(this.allowInvoke(name, runtime), ...after);
    this.targets.push(target);
  }

  /** The gateway signs with its own role, so the runtime can refuse everyone else. `headers` are passed on from the caller. */
  addHttpRuntime(name: string, runtime: agentcore.Runtime, headers: string[], openApi: object): void {
    const target = new agentcore.CfnGatewayTarget(this, `Target-${name}`, {
      gatewayIdentifier: this.gateway.attrGatewayIdentifier,
      name,
      targetConfiguration: {
        http: { agentcoreRuntime: { arn: runtime.agentRuntimeArn, qualifier: 'DEFAULT', schema: { source: { inlinePayload: JSON.stringify(openApi) } } } },
      },
      credentialProviderConfigurations: [{ credentialProviderType: 'GATEWAY_IAM_ROLE' }],
      metadataConfiguration: { allowedRequestHeaders: headers },
    });
    target.node.addDependency(this.allowInvoke(name, runtime));
    this.targets.push(target);
  }

  addPolicy(name: string, effect: 'permit' | 'forbid', action: string, condition: string, description: string): void {
    const policy = new agentcore.CfnPolicy(this, `Policy-${name}`, {
      policyEngineId: this.engine.attrPolicyEngineId,
      name,
      description,
      // The validator cannot look inside a guardrail condition and reports it as a finding.
      validationMode: condition.includes('guardrails') ? 'IGNORE_ALL_FINDINGS' : 'FAIL_ON_ANY_FINDINGS',
      definition: {
        policy: {
          statement:
            `${effect} (principal is AgentCore::OAuthUser, action == AgentCore::Action::"${action}", ` +
            `resource == AgentCore::Gateway::"${this.gateway.attrGatewayArn}")\n${condition};`,
        },
      },
    });
    // Actions exist only once the targets do, and a forbid is refused while no permit covers its action.
    for (const target of this.targets) policy.addDependency(target);
    const previous = this.policies.at(-1);
    if (previous) policy.addDependency(previous);
    this.policies.push(policy);
  }

  /**
   * Refuses the same question asked over and over: at most `max` calls per hour with the same `field`, in one session.
   * Answers are conclusions, but enough of them about one thing would still add up to the original.
   */
  limitRepeats(name: string, action: string, field: string, max: number, description: string): void {
    // The gateway keeps the session history under its own identity. A gateway with an IAM identity template has no entry
    // in the workload identity directory, so IAM sees no resource here (found by testing, 2026-12-24). The condition
    // takes over: only this gateway can use the permission, not whoever holds its role's credentials.
    this.sessionAccess ??= new iam.Policy(this, 'SessionHistory', {
      roles: [this.role],
      statements: [
        new iam.PolicyStatement({
          actions: ['bedrock-agentcore:GetWorkloadAccessToken'],
          resources: ['*'],
          conditions: this.props.identity?.condition,
        }),
      ],
    });
    const seen = `AgentCore::Action::"${action}"::request{ eventResource: resource, input.${field}: context.input.${field} }`;
    this.addPolicy(
      name,
      'forbid',
      action,
      `when { context.input has ${field} }\nwhen temporal { exists (n: Long). ` +
        `(count for (t: Timepoint). where (formerly within 1h (${seen} && tp(t)))) == n && n > ${max} }`,
      description,
    );
    this.policies.at(-1)!.node.addDependency(this.sessionAccess);
  }

  limitPerUser(requestsPerMinute: number): void {
    new agentcore.CfnGatewayRateLimit(this, 'PerUser', {
      gatewayIdentifier: this.gateway.attrGatewayIdentifier,
      description: 'Requests per signed-in user',
      dimensionKeys: ['$.context.jwt.sub'],
      entries: [{ dimensions: { '$.context.jwt.sub': '*' }, requests: [{ rate: requestsPerMinute, period: 'minute' }] }],
    });
  }
}
