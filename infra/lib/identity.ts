import * as cdk from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as secrets from 'aws-cdk-lib/aws-secretsmanager';
import { Construct } from 'constructs';
import { logs } from './logs';
import { Setup } from './setup';

export const ROLES = ['customer', 'dev', 'finance'];

/**
 * Sign-in for the page, plus the confidential client that the main agent uses
 * to swap a user's token for one that is only valid for the sub-agents.
 */
export class Identity extends Construct {
  readonly pool: cognito.UserPool;
  readonly webClient: cognito.UserPoolClient;
  readonly exchangeClient: cognito.CfnUserPoolClient;
  readonly domain: cognito.UserPoolDomain;
  readonly demoPassword: secrets.Secret;
  readonly delegation: cdk.CfnResource;
  readonly delegationName = 'isolation-demo-on-behalf-of';
  readonly audience = 'sub-agents';

  constructor(scope: Construct, id: string, props: { pageUrl: string; setup: Setup; testSignIn: boolean }) {
    super(scope, id);
    const stack = cdk.Stack.of(this);
    this.pool = new cognito.UserPool(this, 'Users', {
      userPoolName: 'isolation-demo',
      selfSignUpEnabled: false,
      signInAliases: { username: true },
      featurePlan: cognito.FeaturePlan.ESSENTIALS,
      passwordPolicy: { minLength: 14, requireLowercase: true, requireUppercase: true, requireDigits: true, requireSymbols: true },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // An exchanged token carries no groups, so the role is looked up again on every exchange.
    // That also means a role change takes effect on the next request, not at the next sign-in.
    const claims = new lambda.Function(this, 'RoleClaim', {
      runtime: lambda.Runtime.PYTHON_3_13,
      architecture: lambda.Architecture.ARM_64,
      handler: 'index.handler',
      description: 'Adds the user role to sign-in and exchanged tokens',
      logGroup: logs(this, 'RoleClaimLogs'),
      code: lambda.Code.fromInline(
        [
          'import boto3',
          'cognito = boto3.client("cognito-idp")',
          `ROLES = ${JSON.stringify(ROLES)}`,
          'def handler(event, context):',
          '    groups = (event["request"].get("groupConfiguration") or {}).get("groupsToOverride") or []',
          '    if not groups and event["triggerSource"] == "TokenGeneration_TokenExchange":',
          '        found = cognito.admin_list_groups_for_user(UserPoolId=event["userPoolId"], Username=event["userName"])',
          '        groups = [g["GroupName"] for g in found["Groups"]]',
          '    role = next((r for r in ROLES if r in groups), None)',
          '    if role:',
          '        claim = {"claimsToAddOrOverride": {"role": role}}',
          '        event["response"]["claimsAndScopeOverrideDetails"] = {"idTokenGeneration": claim, "accessTokenGeneration": claim}',
          '    return event',
        ].join('\n'),
      ),
    });
    this.pool.addTrigger(cognito.UserPoolOperation.PRE_TOKEN_GENERATION_CONFIG, claims, cognito.LambdaVersion.V3_0);

    new iam.Policy(this, 'ReadGroups', {
      roles: [claims.role!],
      statements: [new iam.PolicyStatement({ actions: ['cognito-idp:AdminListGroupsForUser'], resources: [this.pool.userPoolArn] })],
    });

    this.domain = this.pool.addDomain('Domain', {
      cognitoDomain: { domainPrefix: `isolation-demo-${stack.account}` },
      managedLoginVersion: cognito.ManagedLoginVersion.NEWER_MANAGED_LOGIN,
    });
    const scopeInvoke = new cognito.ResourceServerScope({ scopeName: 'invoke', scopeDescription: 'Call the sub-agents' });
    const server = this.pool.addResourceServer('SubAgents', { identifier: this.audience, scopes: [scopeInvoke] });

    this.webClient = this.pool.addClient('Web', {
      userPoolClientName: 'chat-page',
      generateSecret: false,
      // The admin flow needs AWS credentials, so only the test scripts can use it.
      authFlows: { adminUserPassword: props.testSignIn },
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.PROFILE],
        callbackUrls: [`${props.pageUrl}/auth/callback`],
        logoutUrls: [`${props.pageUrl}/`],
      },
      accessTokenValidity: cdk.Duration.hours(1),
      refreshTokenValidity: cdk.Duration.hours(8),
      enableTokenRevocation: true,
      preventUserExistenceErrors: true,
    });
    new cognito.CfnManagedLoginBranding(this, 'LoginPage', {
      userPoolId: this.pool.userPoolId,
      clientId: this.webClient.userPoolClientId,
      useCognitoProvidedValues: true,
    });

    this.exchangeClient = new cognito.CfnUserPoolClient(this, 'Exchange', {
      userPoolId: this.pool.userPoolId,
      clientName: 'main-agent',
      generateSecret: true,
      explicitAuthFlows: ['ALLOW_TOKEN_EXCHANGE_DELEGATION'],
      allowedOAuthFlowsUserPoolClient: true,
      allowedOAuthFlows: ['client_credentials'],
      allowedOAuthScopes: [`${this.audience}/invoke`],
      accessTokenValidity: 15,
      tokenValidityUnits: { accessToken: 'minutes' },
    });
    this.exchangeClient.node.addDependency(server);
    this.exchangeClient.addPropertyOverride('PublishSecretsInAWSSecretsManager', true);

    // AgentCore Identity performs the exchange, so the main agent never holds this secret.
    this.delegation = new cdk.CfnResource(this, 'OnBehalfOf', {
      type: 'AWS::BedrockAgentCore::OAuth2CredentialProvider',
      properties: {
        Name: this.delegationName,
        CredentialProviderVendor: 'CustomOauth2',
        Oauth2ProviderConfigInput: {
          CustomOauth2ProviderConfig: {
            OauthDiscovery: { DiscoveryUrl: this.discoveryUrl },
            ClientId: this.exchangeClient.ref,
            ClientSecretSource: 'EXTERNAL',
            ClientSecretConfig: { SecretId: this.exchangeClient.getAtt('ClientSecretArn').toString(), JsonKey: 'clientSecretValue' },
            ClientAuthenticationMethod: 'CLIENT_SECRET_BASIC',
            OnBehalfOfTokenExchangeConfig: {
              GrantType: 'TOKEN_EXCHANGE',
              TokenExchangeGrantTypeConfig: { ActorTokenContent: 'M2M', ActorTokenScopes: [`${this.audience}/invoke`] },
            },
          },
        },
      },
    });

    this.demoPassword = new secrets.Secret(this, 'DemoPassword', {
      secretName: 'isolation-demo/login-password',
      description: 'Shared password of the three demo users',
      generateSecretString: { passwordLength: 20, excludeCharacters: '\'"\\`$ ', requireEachIncludedType: true },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });
    const users = ROLES.map((role) => {
      const group = new cognito.CfnUserPoolGroup(this, `Group-${role}`, { userPoolId: this.pool.userPoolId, groupName: role });
      const user = new cognito.CfnUserPoolUser(this, `User-${role}`, {
        userPoolId: this.pool.userPoolId,
        username: role,
        messageAction: 'SUPPRESS',
      });
      const member = new cognito.CfnUserPoolUserToGroupAttachment(this, `Member-${role}`, {
        userPoolId: this.pool.userPoolId,
        groupName: role,
        username: role,
      });
      member.addDependency(group);
      member.addDependency(user);
      return user;
    });
    // CloudFormation cannot set a password. This step puts a random one into the secret and into Cognito.
    const password = props.setup.run(
      this,
      'SetPassword',
      { Task: 'password', SecretArn: this.demoPassword.secretArn, UserPoolId: this.pool.userPoolId, Users: ROLES },
      new iam.PolicyStatement({ actions: ['secretsmanager:PutSecretValue'], resources: [this.demoPassword.secretArn] }),
      new iam.PolicyStatement({ actions: ['cognito-idp:AdminSetUserPassword'], resources: [this.pool.userPoolArn] }),
    );
    users.forEach((user) => password.node.addDependency(user));
  }

  get discoveryUrl(): string {
    return `https://cognito-idp.${cdk.Stack.of(this).region}.amazonaws.com/${this.pool.userPoolId}/.well-known/openid-configuration`;
  }
}

/** IAM for agents: one identity per agent, so that a policy can tell agents apart even if they share a role. */
export class AgentIdentities extends Construct {
  readonly issuerArn: string;
  readonly runtimeTemplateArn: string;
  readonly gatewayTemplateArn: string;
  readonly trustDomain: string;

  constructor(scope: Construct, id: string) {
    super(scope, id);
    const stack = cdk.Stack.of(this);
    this.trustDomain = `${stack.account}.isolation-demo.internal`;
    const provider = new cdk.CfnResource(this, 'Provider', {
      type: 'AWS::IAM::WorkloadIdentityProvider',
      properties: { ProviderName: 'isolation-demo', Scheme: 'SPIFFE', WorkloadIdentityDomain: this.trustDomain, ResourceScope: 'ACCOUNT' },
    });
    this.issuerArn = provider.getAtt('Arn').toString();
    const template = (kind: string) =>
      new cdk.CfnResource(this, `${kind}Template`, {
        type: 'AWS::IAM::WorkloadIdentityTemplate',
        properties: {
          TemplateDefinition: {
            TemplateDefinitionArn: `arn:aws:iam::aws:workload-identity-template-definition/bedrock-agentcore.amazonaws.com/${kind}/account-provider-default:1`,
            ReplacementValues: { Name: { Values: [`isolation-demo-${kind}`] }, WorkloadIdentityProviderArn: { Values: [this.issuerArn] } },
          },
        },
      })
        .getAtt('Arn')
        .toString();
    this.runtimeTemplateArn = template('runtime');
    this.gatewayTemplateArn = template('gateway');
  }

  /** Matches the named agent. AgentCore appends a random suffix to the id, and names are unique in an account. */
  subject(kind: 'runtime' | 'gateway', name: string): string {
    return `spiffe://${this.trustDomain}/${cdk.Stack.of(this).region}/bedrock-agentcore/${kind}/${name}/${name}-*`;
  }

  /** For an Allow: the call must come from this agent, not merely from its role. */
  only(kind: 'runtime' | 'gateway', name: string): Record<string, Record<string, string>> {
    return {
      StringLike: { 'aws:OriginIdentity/Subject': this.subject(kind, name) },
      StringEquals: { 'aws:OriginIdentity/Issuer': this.issuerArn },
    };
  }
}
