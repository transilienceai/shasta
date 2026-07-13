import * as cdk from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as rds from 'aws-cdk-lib/aws-rds';
import { Construct } from 'constructs';
import * as path from 'path';
import { config } from './config';

interface AuthStackProps extends cdk.StackProps {
  dbCluster: rds.DatabaseCluster;
}

export class AuthStack extends cdk.Stack {
  public readonly userPool: cognito.UserPool;
  public readonly userPoolClient: cognito.UserPoolClient;  // iOS client
  public readonly webClient: cognito.UserPoolClient;

  constructor(scope: Construct, id: string, props: AuthStackProps) {
    super(scope, id, props);

    // ===== Post-confirmation Lambda — runs on first sign-in via federation =====
    const postConfirmation = new lambda.Function(this, 'PostConfirmation', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'post_confirmation')),
      timeout: cdk.Duration.seconds(30),
      environment: {
        DB_CLUSTER_ARN:     props.dbCluster.clusterArn,
        DB_SECRET_ARN:      props.dbCluster.secret!.secretArn,
        DB_NAME:            'ciso_copilot',
        APPROVAL_RECIPIENT: config.approvalRecipient,  // owner inbox for signup notices
        DOMAIN:             config.domain,
        ENTERPRISE_EMAILS:  config.enterpriseEmails,   // auto-provision these onto 'enterprise' plan
      },
    });
    props.dbCluster.grantDataApiAccess(postConfirmation);
    // Signups are auto-approved; the Lambda only emails a signup notification.
    postConfirmation.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ses:SendEmail', 'ses:SendRawEmail'],
      resources: ['*'],
    }));

    // ===== User Pool =====
    // 'UserPoolV2' — renamed from 'UserPool' on 2026-05-18 to force CFN to create a
    // new resource. The original pool had email mutable: false (Cognito's
    // UpdateUserPool API rejects changing an existing standard attribute's mutability),
    // so the only way to enable email sync on re-sign-in was a new pool.
    this.userPool = new cognito.UserPool(this, 'UserPoolV2', {
      userPoolName:    'ciso-copilot',
      signInAliases:   { email: true },
      autoVerify:      { email: true },
      standardAttributes: {
        email:      { required: true, mutable: true },  // mutable so Cognito can sync email on federated re-sign-in; immutable triggered "user.email: Attribute cannot be updated" on every 2nd sign-in
        givenName:  { required: false, mutable: true },
        familyName: { required: false, mutable: true },
      },
      mfa: cognito.Mfa.OPTIONAL,
      mfaSecondFactor: { sms: false, otp: true },
      passwordPolicy: { minLength: 12, requireDigits: true, requireSymbols: true },
      lambdaTriggers:  { postConfirmation },
      removalPolicy:   cdk.RemovalPolicy.DESTROY,
    });

    // ===== Microsoft Entra OIDC (multi-tenant) =====
    // "Multiple organizations" account type → issuer uses /organizations endpoint
    // which only accepts org accounts (rejects consumer MSAs at the Microsoft layer).
    const microsoft = new cognito.UserPoolIdentityProviderOidc(this, 'Microsoft', {
      userPool:     this.userPool,
      name:         'Microsoft',
      clientId:     config.entraClientId,
      clientSecret: config.entraClientSecret,
      issuerUrl:    'https://login.microsoftonline.com/organizations/v2.0',
      scopes:       ['openid', 'email', 'profile'],
      attributeMapping: {
        email:      cognito.ProviderAttribute.other('email'),
        givenName:  cognito.ProviderAttribute.other('given_name'),
        familyName: cognito.ProviderAttribute.other('family_name'),
      },
    });

    // ===== Google OIDC (Workspace) =====
    const google = new cognito.UserPoolIdentityProviderGoogle(this, 'Google', {
      userPool:     this.userPool,
      clientId:     config.googleClientId,
      clientSecretValue: cdk.SecretValue.unsafePlainText(config.googleClientSecret),
      scopes:       ['openid', 'email', 'profile'],
      attributeMapping: {
        email:      cognito.ProviderAttribute.GOOGLE_EMAIL,
        givenName:  cognito.ProviderAttribute.GOOGLE_GIVEN_NAME,
        familyName: cognito.ProviderAttribute.GOOGLE_FAMILY_NAME,
      },
    });

    // ===== Hosted UI domain — Cognito-managed subdomain for v0; switch to auth.<domain> in Phase A =====
    this.userPool.addDomain('CognitoDomain', {
      cognitoDomain: { domainPrefix: 'ciso-copilot' },
    });

    // ⚠️⚠️⚠️  DEPLOY LANDMINE — READ BEFORE `cdk deploy CisoCopilotAuth`  ⚠️⚠️⚠️
    // `supportedIdentityProviders` below lists ONLY [Microsoft, Google], but at
    // runtime the auth_discover Lambda attaches one per-tenant `MS-<tenantGUID>`
    // OIDC IdP PER CUSTOMER (currently ~33). Any deploy of THIS stack issues
    // UpdateUserPoolClient with the CDK list, WIPING every runtime-added IdP and
    // instantly breaking Microsoft SSO for all customers (incident 2026-07-08).
    // DO NOT deploy CisoCopilotAuth until the stopgap (make CDK stop managing
    // SupportedIdentityProviders) or the broker migration lands. Recovery if you
    // trip it: re-attach all pool IdPs to both clients (see the 2026-07-08
    // restore script / auth_discover._ensure_idp_on_single_client pattern).
    // Tracked: docs/superpowers/specs/2026-07-08-shasta-pentest-quick-wins.md.
    // ===== App client — used by iOS app =====
    this.userPoolClient = this.userPool.addClient('iOSClient', {
      generateSecret: false,                    // public client (mobile)
      preventUserExistenceErrors: true,         // pentest F8 — generic errors for unknown users
      supportedIdentityProviders: [             // ⚠️ see LANDMINE note above — runtime adds MS-<tenant> IdPs
        cognito.UserPoolClientIdentityProvider.custom('Microsoft'),
        cognito.UserPoolClientIdentityProvider.GOOGLE,
      ],
      oAuth: {
        flows:  { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE],
        callbackUrls: [
          `https://auth.${config.domain}/oauth2/idpresponse`,
          'cisocopilot://auth/callback',
        ],
        logoutUrls: [
          `https://${config.domain}/`,
          'cisocopilot://auth/logout',
        ],
      },
      accessTokenValidity:  cdk.Duration.minutes(60),
      idTokenValidity:      cdk.Duration.minutes(60),
      refreshTokenValidity: cdk.Duration.days(30),
    });
    this.userPoolClient.node.addDependency(microsoft);
    this.userPoolClient.node.addDependency(google);

    // ===== Web app client — used by the SPA at app.settlingforless.com =====
    this.webClient = this.userPool.addClient('WebClient', {
      generateSecret: false,                    // public client (browser)
      preventUserExistenceErrors: true,         // pentest F8 — generic errors for unknown users
      supportedIdentityProviders: [             // ⚠️ see LANDMINE note above iOSClient — runtime adds MS-<tenant> IdPs
        cognito.UserPoolClientIdentityProvider.custom('Microsoft'),
        cognito.UserPoolClientIdentityProvider.GOOGLE,
      ],
      oAuth: {
        flows:  { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE],
        callbackUrls: [
          `${config.appDomain}/callback`,                    // canonical domain
          ...(config.legacyAppDomain ? [`https://${config.legacyAppDomain}/callback`] : []),
          'http://localhost:5173/callback',                  // Vite dev server
        ],
        logoutUrls: [
          `${config.appDomain}/`,
          ...(config.legacyAppDomain ? [`https://${config.legacyAppDomain}/`] : []),
          'http://localhost:5173/',
        ],
      },
      accessTokenValidity:  cdk.Duration.minutes(60),
      idTokenValidity:      cdk.Duration.minutes(60),
      refreshTokenValidity: cdk.Duration.days(30),
    });
    this.webClient.node.addDependency(microsoft);
    this.webClient.node.addDependency(google);

    new cdk.CfnOutput(this, 'UserPoolId',       { value: this.userPool.userPoolId });
    new cdk.CfnOutput(this, 'UserPoolClientId', { value: this.userPoolClient.userPoolClientId });
    new cdk.CfnOutput(this, 'WebClientId',      { value: this.webClient.userPoolClientId });
    new cdk.CfnOutput(this, 'CognitoDomain',    { value: `ciso-copilot.auth.${config.awsRegion}.amazoncognito.com` });
  }
}
