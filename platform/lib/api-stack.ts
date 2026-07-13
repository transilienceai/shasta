import * as cdk from 'aws-cdk-lib';
import * as apigw from 'aws-cdk-lib/aws-apigateway';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as ecr from 'aws-cdk-lib/aws-ecr';
import * as rds from 'aws-cdk-lib/aws-rds';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as events from 'aws-cdk-lib/aws-events';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as secretsmanager from 'aws-cdk-lib/aws-secretsmanager';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Construct } from 'constructs';
import * as path from 'path';
import * as fs from 'fs';
import { config } from './config';

// Browser origins permitted to make cross-origin calls to browser-facing
// endpoints (pentest F6/F7). Never '*' / reflected — see the pentest report.
const ALLOWED_WEB_ORIGINS: string[] = [
  config.appDomain,                                                    // https://shasta.transilience.cloud
  ...(config.legacyAppDomain ? [`https://${config.legacyAppDomain}`] : []),
  'http://localhost:5173',                                             // Vite dev server
];

// Bundles a Lambda's own directory PLUS scanner_core/framework_meta.py
// (the canonical FRAMEWORK_META dict). Lets multiple read-side Lambdas
// share one source of truth for framework metadata without per-Lambda
// duplication or a Layer. Uses Node's fs.cpSync (no shell, no injection
// surface) and skips __pycache__/*.pyc so the asset hash is deterministic
// regardless of the developer's Python bytecode version.
//
// Docker bundling is NOT supported by this helper — CDK only mounts the
// asset source at /asset-input, so `../scanner_core/` isn't reachable
// from inside the container. If local bundling fails we re-throw rather
// than silently falling through to the broken Docker command. If a future
// CI environment forces Docker bundling, switch to an asset rooted at
// platform/lambda/ with `exclude` filters; the Docker command below is
// retained only to satisfy CDK's BundlingOptions schema.
function lambdaCodeWithSharedMeta(lambdaDir: string): lambda.Code {
  const sourceDir = path.join(__dirname, '..', 'lambda', lambdaDir);
  const sharedFile = path.join(__dirname, '..', 'lambda', 'scanner_core', 'framework_meta.py');
  const skipBytecode = (src: string) =>
    !src.includes('__pycache__') && !src.endsWith('.pyc');
  return lambda.Code.fromAsset(sourceDir, {
    bundling: {
      image: lambda.Runtime.PYTHON_3_12.bundlingImage,
      command: [
        'bash', '-c',
        // Unreachable under normal use — local.tryBundle returns true.
        // Schema-required only; see helper docstring above.
        'echo "Docker bundling not supported for lambdaCodeWithSharedMeta" >&2 && exit 1',
      ],
      local: {
        tryBundle(outputDir: string): boolean {
          try {
            fs.cpSync(sourceDir, outputDir, { recursive: true, filter: skipBytecode });
            fs.cpSync(sharedFile, path.join(outputDir, 'framework_meta.py'));
            return true;
          } catch (err) {
            // Loud failure beats silent fallthrough to the (unsupported)
            // Docker path. Surface the root cause.
            throw new Error(
              `lambdaCodeWithSharedMeta local bundle failed for ${lambdaDir}: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        },
      },
    },
  });
}

interface ApiStackProps extends cdk.StackProps {
  userPool:           cognito.UserPool;
  userPoolClient:     cognito.UserPoolClient;   // iOS
  webClient:          cognito.UserPoolClient;
  dbCluster:          rds.DatabaseCluster;
  eventBus:           events.EventBus;
  cdnDistribution:    cloudfront.Distribution;
  shastaRunnerEntra:  lambda.IFunction;
  gcpScanTaskDefFamily:             string;
  scanCluster:                 ecs.Cluster;
  // Task def family name (e.g. "ciso-copilot-aws-scan"). Passed as a plain
  // string to avoid a cross-stack CFN export on an ARN that changes every
  // revision. ECS RunTask accepts the family name and picks the latest active
  // revision; the IAM policy uses a wildcard (:*) over all revisions.
  scanTaskDefFamily:           string;
  scanTaskDefTaskRoleArn:      string;
  scanTaskDefExecutionRoleArn: string;
  azureScanTaskDefFamily:           string;
  vpc:                     ec2.IVpc;
  scanTaskSecurityGroupId: string;
  entraAppId:         string;
  entraScannerSecret: secretsmanager.ISecret;
  openaiApiKeySecret: secretsmanager.ISecret;
  aiScanQueue:        sqs.IQueue;
  cognitoDomain:      string;   // e.g. ciso-copilot.auth.us-east-1.amazoncognito.com
  webRedirectUri:     string;   // e.g. https://<cdn>/callback
  toolsLambdaRepo:    ecr.IRepository;
  // MCP Connectors (Slice 1) — KMS envelope key for per-row token encryption +
  // DDB table for short-lived PKCE verifiers. Created in DataStack so the
  // KMS key + table outlive ApiStack redeploys.
  connectorTokensKey: kms.IKey;
  pkceVerifierTable:  dynamodb.ITable;
  // Slice 2.4 broadcast queue. Optional so the stack can deploy before the
  // queue exists (initial bootstrap). When present, the queue URL is injected
  // into the caller Lambdas (connections_list, onboarding_{azure,gcp}_complete)
  // and forwarded as a RunTask container override — the only way to get the
  // env var onto the Azure + GCP Fargate scanners, since CDK ContainerDefinition
  // has no post-construction env mutation API. IAM grant lives on the task
  // roles in ScanStack.
  autonomousBroadcastQueue?: sqs.IQueue;
}

export class ApiStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: ApiStackProps) {
    super(scope, id, props);

    // CFN's actual resource limit was raised to 1000 in Nov 2024 but CDK's
    // soft cap stays at 500. We lift it to 1000 via the context flag
    // `@aws-cdk/core:stackResourceLimit` set in cdk.json so synth proceeds.

    const dbEnv = {
      DB_CLUSTER_ARN: props.dbCluster.clusterArn,
      DB_SECRET_ARN:  props.dbCluster.secret!.secretArn,
      DB_NAME:        'ciso_copilot',
    };

    // ========================================================================
    // /me — caller's user + tenant status
    // ========================================================================
    const meFn = new lambda.Function(this, 'MeFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'me')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        ...dbEnv,
        ADMIN_EMAILS: config.adminEmails,
      },
    });
    props.dbCluster.grantDataApiAccess(meFn);

    // ========================================================================
    // Phase A endpoints
    // ========================================================================

    // CFN Console requires an S3 URL (not CloudFront). We presign a short-lived
    // S3 GET in the Lambda instead; here we just pass bucket+key.
    const cfnTemplateBucket = `ciso-copilot-cdn-${this.account}`;
    const cfnTemplateKey    = 'cfn/aws-onboard.yaml';
    const cfnTemplateUrl    = `https://${props.cdnDistribution.distributionDomainName}/cfn/aws-onboard.yaml`;
    // Built using the v1 prefix from the existing API stage. We use a self-referential
    // string for the complete-webhook because we don't have the API URL until after
    // synth — accepting the indirection.
    const completeWebhookUrl = `${config.apiBaseUrl}/onboarding/aws/complete`;

    const onboardingInitiateFn = new lambda.Function(this, 'OnboardingAwsInitiateFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_aws_initiate')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        ...dbEnv,
        CFN_TEMPLATE_BUCKET:   cfnTemplateBucket,
        CFN_TEMPLATE_KEY:      cfnTemplateKey,
        COMPLETE_WEBHOOK_URL:  completeWebhookUrl,
        OUR_ACCOUNT_ID:        this.account,
        CENTRAL_EVENT_BUS_ARN: props.eventBus.eventBusArn,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingInitiateFn);
    onboardingInitiateFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['s3:GetObject'],
      resources: [`arn:aws:s3:::${cfnTemplateBucket}/${cfnTemplateKey}`],
    }));

    const onboardingCompleteFn = new lambda.Function(this, 'OnboardingAwsCompleteFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_aws_complete')),
      timeout: cdk.Duration.seconds(30),
      environment: {
        ...dbEnv,
        CENTRAL_EVENT_BUS_ARN:  props.eventBus.eventBusArn,
        SCAN_CLUSTER_ARN:       props.scanCluster.clusterArn,
        // Pass the family name; ECS RunTask resolves to the latest active
        // revision. This avoids a cross-stack CFN export on a revision ARN.
        SCAN_TASK_DEF_ARN:      props.scanTaskDefFamily,
        SCAN_SUBNET_IDS:        props.vpc.privateSubnets.map(s => s.subnetId).join(','),
        SCAN_SECURITY_GROUP_ID: props.scanTaskSecurityGroupId,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingCompleteFn);
    onboardingCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'secretsmanager:CreateSecret',
        'secretsmanager:PutSecretValue',
        'secretsmanager:GetSecretValue',
      ],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/connections/*`],
    }));
    onboardingCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['events:PutPermission', 'events:DescribeEventBus'],
      resources: [props.eventBus.eventBusArn],
    }));
    // Allow starting the scanner Fargate task to kick off the initial scan.
    // Wildcard over all revisions (:*) so this policy survives task-def updates
    // without a cross-stack CFN export dependency.
    onboardingCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.scanTaskDefFamily}:*`],
    }));
    onboardingCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [
        props.scanTaskDefTaskRoleArn,
        props.scanTaskDefExecutionRoleArn,
      ],
    }));

    const connectionsListFn = new lambda.Function(this, 'ConnectionsListFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'connections_list')),
      timeout: cdk.Duration.seconds(15),
      environment: {
        ...dbEnv,
        AZURE_SCAN_TASK_DEF:    props.azureScanTaskDefFamily,
        ENTRA_RUNNER_FN:        props.shastaRunnerEntra.functionName,
        GCP_SCAN_TASK_DEF:      props.gcpScanTaskDefFamily,
        SCAN_CLUSTER_ARN:       props.scanCluster.clusterArn,
        SCAN_TASK_DEF_ARN:      props.scanTaskDefFamily,
        SCAN_SUBNET_IDS:        props.vpc.privateSubnets.map(s => s.subnetId).join(','),
        SCAN_SECURITY_GROUP_ID: props.scanTaskSecurityGroupId,
        ...(props.autonomousBroadcastQueue
          ? { AUTONOMOUS_BROADCAST_QUEUE_URL: props.autonomousBroadcastQueue.queueUrl }
          : {}),
      },
    });
    props.dbCluster.grantDataApiAccess(connectionsListFn);
    // Rescan dispatches into the Entra scanner Lambda (AWS / Azure / GCP
    // rescans use ecs:RunTask) + reads/deletes the per-connection secret.
    props.shastaRunnerEntra.grantInvoke(connectionsListFn);
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'secretsmanager:GetSecretValue',
        'secretsmanager:DeleteSecret',
      ],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/connections/*`],
    }));
    // Allow the rescan path to start the v2 Fargate scanner task.
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.scanTaskDefFamily}:*`],
    }));
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.azureScanTaskDefFamily}:*`],
    }));
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [
        props.scanTaskDefTaskRoleArn,
        props.scanTaskDefExecutionRoleArn,
      ],
    }));
    // Azure scan task roles — name-pattern scoped (the Azure task def lives
    // in the Scan stack; a name pattern avoids a cross-stack export).
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [`arn:aws:iam::${this.account}:role/CisoCopilotScan-AzureScanTaskDef*`],
    }));
    // GCP scan task — RunTask on the gcp-scan family; PassRole for the
    // task role (the literal 'ciso-copilot-gcp-scanner' role) + the
    // CDK-named execution role (name-pattern scoped, no cross-stack export).
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.gcpScanTaskDefFamily}:*`],
    }));
    connectionsListFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [
        `arn:aws:iam::${this.account}:role/ciso-copilot-gcp-scanner`,
        `arn:aws:iam::${this.account}:role/CisoCopilotScan-GcpScanTaskDef*`,
      ],
    }));

    const findingsListFn = new lambda.Function(this, 'FindingsListFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'findings_list')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(findingsListFn);

    const eventsListFn = new lambda.Function(this, 'EventsListFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'events_list')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(eventsListFn);

    const complianceSummaryFn = new lambda.Function(this, 'ComplianceSummaryFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambdaCodeWithSharedMeta('compliance_summary'),
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(complianceSummaryFn);

    const findingsSummaryFn = new lambda.Function(this, 'FindingsSummaryFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'findings_summary')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(findingsSummaryFn);

    const aiSummaryFn = new lambda.Function(this, 'AiSummaryFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambdaCodeWithSharedMeta('ai_summary'),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(aiSummaryFn);

    // /v1/ai/bom — CycloneDX-ML 1.6 AI-BOM export. Lambda has a
    // cyclonedx-python-lib dependency in requirements.txt; pip-installs
    // it into the asset at synth time via Docker bundling.
    const aiBomExportFn = new lambda.Function(this, 'AiBomExportFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(
        path.join(__dirname, '..', 'lambda', 'ai_bom_export'),
        {
          bundling: {
            image: lambda.Runtime.PYTHON_3_12.bundlingImage,
            command: [
              'bash', '-c',
              'pip install --no-cache-dir -r requirements.txt -t /asset-output && cp -r . /asset-output/',
            ],
          },
        },
      ),
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(aiBomExportFn);

    const findingsRollupFn = new lambda.Function(this, 'FindingsRollupFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'findings_rollup')),
      timeout: cdk.Duration.seconds(30),
      memorySize: 1024,    // aggregates ~500 rows in-memory; headroom for growth
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(findingsRollupFn);

    const risksFn = new lambda.Function(this, 'RisksFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'risks')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(risksFn);

    const policiesFn = new lambda.Function(this, 'PoliciesFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'policies')),
      timeout: cdk.Duration.minutes(5),      // generate-all enriches 8 policies in parallel
      memorySize: 1024,                      // ThreadPoolExecutor + 8 HTTPS connections
      environment: { ...dbEnv, ANTHROPIC_SECRET_NAME: 'ciso-copilot/anthropic-api-key' },
    });
    props.dbCluster.grantDataApiAccess(policiesFn);
    policiesFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/anthropic-api-key*`],
    }));

    const questionnairesFn = new lambda.Function(this, 'QuestionnairesFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'questionnaires')),
      timeout: cdk.Duration.seconds(45),     // Anthropic suggest can take ~5-15s
      memorySize: 512,
      environment: { ...dbEnv, ANTHROPIC_SECRET_NAME: 'ciso-copilot/anthropic-api-key' },
    });
    props.dbCluster.grantDataApiAccess(questionnairesFn);
    questionnairesFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/anthropic-api-key*`],
    }));

    const trustFn = new lambda.Function(this, 'TrustFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'trust')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(trustFn);

    const adminTenantsFn = new lambda.Function(this, 'AdminTenantsFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'admin_tenants')),
      timeout: cdk.Duration.seconds(15),
      memorySize: 512,
      environment: {
        ...dbEnv,
        ADMIN_EMAILS: config.adminEmails,
        DOMAIN:       config.domain,
      },
    });
    props.dbCluster.grantDataApiAccess(adminTenantsFn);
    adminTenantsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ses:SendEmail', 'ses:SendRawEmail'],
      resources: ['*'],
    }));

    // ========================================================================
    // /v1/ai/connections/github/* — GitHub App install + listing
    // ========================================================================
    const aiGithubFn = new lambda.Function(this, 'AiGithubFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'ai_github'), {
        bundling: {
          image: lambda.Runtime.PYTHON_3_12.bundlingImage,
          // Force the bundling container to linux/amd64 AND tell pip to pull
          // manylinux x86_64 wheels (not the host platform's). Without this,
          // pip on Apple-Silicon Macs installs darwin-arm64 cryptography
          // wheels and the Lambda fails at import with
          // "_rust.abi3.so: cannot open shared object file".
          platform: 'linux/amd64',
          command: [
            'bash', '-c',
            'pip install --no-cache-dir ' +
            '--platform manylinux2014_x86_64 ' +
            '--implementation cp ' +
            '--python-version 3.12 ' +
            '--only-binary=:all: ' +
            '-r requirements.txt -t /asset-output && ' +
            'cp -au . /asset-output',
          ],
        },
      }),
      timeout:    cdk.Duration.seconds(15),
      memorySize: 512,
      environment: {
        ...dbEnv,
        GITHUB_APP_SECRET_ARN: `arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/github-app/credentials`,
        STATE_JWT_SECRET_ARN:  `arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/state-jwt-signing-key`,
        GITHUB_APP_SLUG:       'ciso-copilot',
        WEB_CALLBACK_URL:      `${config.appDomain}/ai/install/callback`,
      },
    });
    props.dbCluster.grantDataApiAccess(aiGithubFn);
    aiGithubFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [
        `arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/github-app/credentials*`,
        `arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/state-jwt-signing-key*`,
      ],
    }));

    // ========================================================================
    // /v1/ai/scans + /v1/entities — start scans, browse the unified inventory,
    // walk the per-entity trust graph. Replaces ai_scan_api (SP1).
    // ========================================================================
    const entitiesApiFn = new lambda.Function(this, 'EntitiesApiFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'entities_api')),
      timeout:    cdk.Duration.seconds(15),
      memorySize: 512,
      environment: {
        ...dbEnv,
        AI_SCAN_QUEUE_URL: props.aiScanQueue.queueUrl,
      },
    });
    props.dbCluster.grantDataApiAccess(entitiesApiFn);
    props.aiScanQueue.grantSendMessages(entitiesApiFn);

    // ========================================================================
    // REST API + authorizer
    // ========================================================================
    const api = new apigw.RestApi(this, 'RestApi', {
      restApiName: 'ciso-copilot',
      deployOptions: {
        stageName:    'v1',
        loggingLevel: apigw.MethodLoggingLevel.INFO,
      },
      defaultCorsPreflightOptions: {
        // Multi-origin allow-list (pentest F7). CDK renders an origin-echo
        // velocity template: listed origins are echoed back, anything else
        // falls through to the first origin (which the browser then rejects).
        // Dev-safe — localhost stays in the list.
        allowOrigins: ALLOWED_WEB_ORIGINS,
        allowMethods: apigw.Cors.ALL_METHODS,
        allowHeaders: ['Content-Type', 'Authorization'],
      },
    });

    // Pin the deployment logicalId so CisoCopilotApi-only redeploys don't
    // clobber routes added by CisoCopilotAi. Bump 'v1' → 'v2' only on
    // intentional major route-layout changes. See
    // docs/superpowers/specs/2026-06-10-ai-stack-extraction-design.md §5.d
    api.latestDeployment?.addToLogicalId({ aiStackExtensionVersion: 'v1' });

    // Gateway-level rejections (e.g., 401 from the Cognito authorizer on expired
    // tokens) don't reach our Lambdas, so they don't pick up the CORS header
    // those Lambdas now emit. Add them at the gateway response layer too,
    // otherwise the browser dies on CORS preflight before showing the real
    // error and the user just sees a generic bounce.
    const corsHeaders = {
      'Access-Control-Allow-Origin':  "'*'",
      'Access-Control-Allow-Headers': "'Content-Type,Authorization'",
    };
    api.addGatewayResponse('Default4xx',   { type: apigw.ResponseType.DEFAULT_4XX,   responseHeaders: corsHeaders });
    api.addGatewayResponse('Default5xx',   { type: apigw.ResponseType.DEFAULT_5XX,   responseHeaders: corsHeaders });
    api.addGatewayResponse('Unauthorized', { type: apigw.ResponseType.UNAUTHORIZED,  responseHeaders: corsHeaders, statusCode: '401' });
    api.addGatewayResponse('AccessDenied', { type: apigw.ResponseType.ACCESS_DENIED, responseHeaders: corsHeaders });

    const cognitoAuth = new apigw.CognitoUserPoolsAuthorizer(this, 'CognitoAuthorizer', {
      cognitoUserPools: [props.userPool],
    });
    const authedOpts: apigw.MethodOptions = {
      authorizer:        cognitoAuth,
      authorizationType: apigw.AuthorizationType.COGNITO,
    };

    // Cross-stack exports for CisoCopilotAi (see docs/superpowers/specs/2026-06-10-ai-stack-extraction-design.md §5.a)
    new cdk.CfnOutput(this, 'RestApiId', {
      value:      api.restApiId,
      exportName: 'CisoCopilotApi-RestApiId',
      description: 'Consumed by CisoCopilotAi via Fn.importValue',
    });
    new cdk.CfnOutput(this, 'RootResourceId', {
      value:      api.restApiRootResourceId,
      exportName: 'CisoCopilotApi-RootResourceId',
      description: 'Consumed by CisoCopilotAi via Fn.importValue',
    });
    new cdk.CfnOutput(this, 'CognitoAuthorizerId', {
      value:      cognitoAuth.authorizerId,
      exportName: 'CisoCopilotApi-CognitoAuthorizerId',
      description: 'Consumed by CisoCopilotAi via Fn.importValue',
    });

    // /me — GET caller's user+tenant + POST device-token registration.
    const deviceTokenFn = new lambda.Function(this, 'DeviceTokenRegisterFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'device_token_register')),
      timeout: cdk.Duration.seconds(10),
      environment: { ...dbEnv },
    });
    props.dbCluster.grantDataApiAccess(deviceTokenFn);

    const meRes = api.root.addResource('me');
    meRes.addMethod('GET', new apigw.LambdaIntegration(meFn), authedOpts);
    meRes.addResource('device-token').addMethod(
      'POST', new apigw.LambdaIntegration(deviceTokenFn), authedOpts,
    );

    // /admin namespace — in-app admin endpoints (Cognito-authed, gated to
    // ADMIN_EMAILS). The email-link Approve/Reject flow was removed 2026-07-07
    // when signups became auto-approved.
    const adminRes     = api.root.addResource('admin');
    const adminTenants = adminRes.addResource('tenants');
    const adminTenantById = adminTenants.addResource('{id}');

    // Onboarding
    const onboarding   = api.root.addResource('onboarding');
    const onboardingAws = onboarding.addResource('aws');
    onboardingAws.addResource('initiate').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingInitiateFn), authedOpts,
    );
    // /complete is NOT JWT-authed — authenticated via external_id in the body.
    onboardingAws.addResource('complete').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingCompleteFn),
    );

    // /connections — list + per-id rescan + delete (same Lambda dispatches).
    const connectionsRes  = api.root.addResource('connections');
    const connectionByIdRes = connectionsRes.addResource('{id}');
    connectionsRes.addMethod('GET', new apigw.LambdaIntegration(connectionsListFn), authedOpts);
    connectionByIdRes.addMethod('DELETE', new apigw.LambdaIntegration(connectionsListFn), authedOpts);
    connectionByIdRes.addMethod('PATCH', new apigw.LambdaIntegration(connectionsListFn), authedOpts);
    connectionByIdRes.addResource('rescan').addMethod(
      'POST', new apigw.LambdaIntegration(connectionsListFn), authedOpts,
    );

    // GET /events  +  GET /events/{event_id}  +  POST /events/{event_id}/feedback
    const eventsRes    = api.root.addResource('events');
    const eventIdResource = eventsRes.addResource('{event_id}');
    eventsRes.addMethod('GET', new apigw.LambdaIntegration(eventsListFn), authedOpts);
    eventIdResource.addMethod('GET', new apigw.LambdaIntegration(eventsListFn), authedOpts);
    const feedbackResource = eventIdResource.addResource('feedback');
    feedbackResource.addMethod('POST',
      new apigw.LambdaIntegration(eventsListFn),
      { authorizer: cognitoAuth, authorizationType: apigw.AuthorizationType.COGNITO });

    api.root.addResource('compliance').addResource('summary').addMethod(
      'GET', new apigw.LambdaIntegration(complianceSummaryFn), authedOpts,
    );


    const findingsRes = api.root.addResource('findings');
    // GET /admin/tenants            — list pending/all tenants (Cognito-authed)
    // POST /admin/tenants/{id}/action — body {decision:"approve"|"reject"}
    adminTenants.addMethod('GET', new apigw.LambdaIntegration(adminTenantsFn), authedOpts);
    adminTenantById.addResource('action').addMethod(
      'POST', new apigw.LambdaIntegration(adminTenantsFn), authedOpts,
    );

    // /risks — risk register CRUD
    const risksRes = api.root.addResource('risks');
    risksRes.addMethod('GET',  new apigw.LambdaIntegration(risksFn), authedOpts);
    risksRes.addMethod('POST', new apigw.LambdaIntegration(risksFn), authedOpts);
    const risksId = risksRes.addResource('{id}');
    risksId.addMethod('PATCH', new apigw.LambdaIntegration(risksFn), authedOpts);

    // /policies — policy templates + drafts (lifted from Shasta policies/)
    const policiesRes = api.root.addResource('policies');
    policiesRes.addMethod('GET',  new apigw.LambdaIntegration(policiesFn), authedOpts);
    policiesRes.addMethod('POST', new apigw.LambdaIntegration(policiesFn), authedOpts);
    policiesRes.addResource('templates').addMethod('GET', new apigw.LambdaIntegration(policiesFn), authedOpts);
    policiesRes.addResource('generate-all').addMethod('POST', new apigw.LambdaIntegration(policiesFn), authedOpts);
    const policyId = policiesRes.addResource('{id}');
    policyId.addMethod('GET',   new apigw.LambdaIntegration(policiesFn), authedOpts);
    policyId.addMethod('PATCH', new apigw.LambdaIntegration(policiesFn), authedOpts);
    policyId.addResource('enrich').addMethod('POST', new apigw.LambdaIntegration(policiesFn), authedOpts);

    // /trust (authed) + /public/trust/{slug} (UNAUTHED) — public posture page.
    const trustRes = api.root.addResource('trust');
    trustRes.addMethod('GET', new apigw.LambdaIntegration(trustFn), authedOpts);
    trustRes.addMethod('PUT', new apigw.LambdaIntegration(trustFn), authedOpts);
    const publicRes = api.root.addResource('public');
    publicRes.addResource('trust').addResource('{slug}').addMethod(
      'GET', new apigw.LambdaIntegration(trustFn),  // NO authedOpts — public
    );

    // /questionnaires — questionnaire banks + auto-fill from findings (Shasta questionnaire/ lift)
    const qsRes = api.root.addResource('questionnaires');
    qsRes.addMethod('GET',  new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    qsRes.addMethod('POST', new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    qsRes.addResource('templates').addMethod('GET', new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    qsRes.addResource('from-excel').addMethod('POST', new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    const qsId = qsRes.addResource('{id}');
    qsId.addMethod('GET', new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    const qsItem = qsId.addResource('items').addResource('{iid}');
    qsItem.addMethod('PATCH', new apigw.LambdaIntegration(questionnairesFn), authedOpts);
    qsItem.addMethod('POST',  new apigw.LambdaIntegration(questionnairesFn), authedOpts);  // AI suggest

    findingsRes.addResource('summary').addMethod(
      'GET', new apigw.LambdaIntegration(findingsSummaryFn), authedOpts,
    );
    findingsRes.addResource('rollup').addMethod(
      'GET', new apigw.LambdaIntegration(findingsRollupFn), authedOpts,
    );
    findingsRes.addMethod(
      'GET', new apigw.LambdaIntegration(findingsListFn), authedOpts,
    );

    // ========================================================================
    // Phase B — Azure onboarding
    // ========================================================================

    const azureScriptUrl    = `https://${props.cdnDistribution.distributionDomainName}/cfn/azure/onboard.sh`;
    const azureCompleteUrl  = `${config.apiBaseUrl}/onboarding/azure/complete`;

    const onboardingAzureInitiateFn = new lambda.Function(this, 'OnboardingAzureInitiateFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_azure_initiate')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        ...dbEnv,
        AZURE_SCRIPT_URL:    azureScriptUrl,
        AZURE_COMPLETE_URL:  azureCompleteUrl,
        OUR_ACCOUNT_ID:      this.account,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingAzureInitiateFn);

    const onboardingAzureCompleteFn = new lambda.Function(this, 'OnboardingAzureCompleteFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_azure_complete')),
      timeout: cdk.Duration.seconds(30),
      environment: {
        ...dbEnv,
        AZURE_SCAN_TASK_DEF:    props.azureScanTaskDefFamily,
        SCAN_CLUSTER_ARN:       props.scanCluster.clusterArn,
        SCAN_SUBNET_IDS:        props.vpc.privateSubnets.map(s => s.subnetId).join(','),
        SCAN_SECURITY_GROUP_ID: props.scanTaskSecurityGroupId,
        ...(props.autonomousBroadcastQueue
          ? { AUTONOMOUS_BROADCAST_QUEUE_URL: props.autonomousBroadcastQueue.queueUrl }
          : {}),
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingAzureCompleteFn);
    onboardingAzureCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'secretsmanager:CreateSecret',
        'secretsmanager:PutSecretValue',
        'secretsmanager:GetSecretValue',
      ],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/connections/*`],
    }));
    onboardingAzureCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.azureScanTaskDefFamily}:*`],
    }));
    onboardingAzureCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [`arn:aws:iam::${this.account}:role/CisoCopilotScan-AzureScanTaskDef*`],
    }));

    const onboardingAzure = onboarding.addResource('azure');
    onboardingAzure.addResource('initiate').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingAzureInitiateFn), authedOpts,
    );
    onboardingAzure.addResource('complete').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingAzureCompleteFn),
    );

    // ========================================================================
    // Phase C — Entra onboarding (admin-consent flow)
    // ========================================================================

    // Self-referential URL for the Entra consent callback. Read from config so
    // the repo stays operator-agnostic.
    const entraCallbackUrl = `${config.apiBaseUrl}/onboarding/entra/callback`;

    const onboardingEntraInitiateFn = new lambda.Function(this, 'OnboardingEntraInitiateFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_entra_initiate')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        ...dbEnv,
        ENTRA_APP_ID:         props.entraAppId,
        ENTRA_CALLBACK_URL:   entraCallbackUrl,
        OUR_ACCOUNT_ID:       this.account,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingEntraInitiateFn);

    const onboardingEntraCallbackFn = new lambda.Function(this, 'OnboardingEntraCallbackFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_entra_callback')),
      timeout: cdk.Duration.seconds(30),
      environment: {
        ...dbEnv,
        ENTRA_RUNNER_FN: props.shastaRunnerEntra.functionName,
        // Canonical web app domain — the success-page link sends the user
        // here, NOT to the cdn.* asset CloudFront. Read from config so the
        // repo stays operator-agnostic.
        APP_DOMAIN:      config.appDomain,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingEntraCallbackFn);
    props.shastaRunnerEntra.grantInvoke(onboardingEntraCallbackFn);

    const onboardingEntra = onboarding.addResource('entra');
    onboardingEntra.addResource('initiate').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingEntraInitiateFn), authedOpts,
    );
    // /callback is GET (Microsoft redirects user's browser here)
    onboardingEntra.addResource('callback').addMethod(
      'GET', new apigw.LambdaIntegration(onboardingEntraCallbackFn),
    );

    // ========================================================================
    // Phase D — GCP onboarding (Workload Identity Federation)
    // ========================================================================

    const gcpScriptUrl    = `https://${props.cdnDistribution.distributionDomainName}/cfn/gcp/onboard.sh`;
    const gcpCompleteUrl  = `${config.apiBaseUrl}/onboarding/gcp/complete`;

    const onboardingGcpInitiateFn = new lambda.Function(this, 'OnboardingGcpInitiateFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_gcp_initiate')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        ...dbEnv,
        GCP_SCRIPT_URL:    gcpScriptUrl,
        GCP_COMPLETE_URL:  gcpCompleteUrl,
        OUR_ACCOUNT_ID:    this.account,
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingGcpInitiateFn);

    const onboardingGcpCompleteFn = new lambda.Function(this, 'OnboardingGcpCompleteFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'onboarding_gcp_complete')),
      timeout: cdk.Duration.seconds(30),
      environment: {
        ...dbEnv,
        GCP_SCAN_TASK_DEF:      props.gcpScanTaskDefFamily,
        SCAN_CLUSTER_ARN:       props.scanCluster.clusterArn,
        SCAN_SUBNET_IDS:        props.vpc.privateSubnets.map(s => s.subnetId).join(','),
        SCAN_SECURITY_GROUP_ID: props.scanTaskSecurityGroupId,
        ...(props.autonomousBroadcastQueue
          ? { AUTONOMOUS_BROADCAST_QUEUE_URL: props.autonomousBroadcastQueue.queueUrl }
          : {}),
      },
    });
    props.dbCluster.grantDataApiAccess(onboardingGcpCompleteFn);
    onboardingGcpCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ecs:RunTask'],
      resources: [`arn:aws:ecs:${this.region}:${this.account}:task-definition/${props.gcpScanTaskDefFamily}:*`],
    }));
    onboardingGcpCompleteFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['iam:PassRole'],
      resources: [
        `arn:aws:iam::${this.account}:role/ciso-copilot-gcp-scanner`,
        `arn:aws:iam::${this.account}:role/CisoCopilotScan-GcpScanTaskDef*`,
      ],
    }));

    const onboardingGcp = onboarding.addResource('gcp');
    onboardingGcp.addResource('initiate').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingGcpInitiateFn), authedOpts,
    );
    onboardingGcp.addResource('complete').addMethod(
      'POST', new apigw.LambdaIntegration(onboardingGcpCompleteFn),
    );

    // ========================================================================
    // Phase E — Voice session (OpenAI Realtime ephemeral key mint)
    // ========================================================================

    const voiceSessionFn = new lambda.Function(this, 'VoiceSessionFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'voice_session')),
      timeout: cdk.Duration.seconds(15),
      environment: {
        ...dbEnv,
        OPENAI_SECRET_NAME: props.openaiApiKeySecret.secretName,
        // mcp_oauth.discover_tools is invoked from this Lambda to build the
        // per-user tool registry. discover_tools → refresh_if_near_expiry
        // → decrypt_token reads CONNECTOR_TOKENS_KEY_ARN; refresh_token
        // lazy-loads Slack client creds from SSM.
        CONNECTOR_TOKENS_KEY_ARN: props.connectorTokensKey.keyArn,
      },
    });
    props.dbCluster.grantDataApiAccess(voiceSessionFn);
    props.openaiApiKeySecret.grantRead(voiceSessionFn);
    props.connectorTokensKey.grantEncryptDecrypt(voiceSessionFn);
    // SSM:GetParameter + KMS:Decrypt on alias/aws/ssm so
    // session._ensure_provider_secrets can fetch Slack OAuth client creds
    // for refresh_token. Same params connectorsFn reads.
    voiceSessionFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ssm:GetParameter'],
      resources: [
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-secret`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-secret`,
      ],
    }));
    voiceSessionFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['kms:Decrypt'],
      resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`],
    }));

    api.root.addResource('voice').addResource('session').addMethod(
      'POST', new apigw.LambdaIntegration(voiceSessionFn), authedOpts,
    );

    // ========================================================================
    // /auth/discover-tenant — email → Cognito IdP routing (UNAUTHED, pre-login)
    // ========================================================================
    // Lazily creates per-tenant Microsoft IdPs in Cognito so we can federate
    // multi-tenant Microsoft (Cognito validates id_token issuer strictly, so
    // each customer's tenant needs its own IdP entry).

    const authDiscoverFn = new lambda.Function(this, 'AuthDiscoverFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'auth_discover')),
      timeout: cdk.Duration.seconds(10),
      environment: {
        USER_POOL_ID:                props.userPool.userPoolId,
        USER_POOL_CLIENT_ID:         props.userPoolClient.userPoolClientId,  // iOS
        WEB_POOL_CLIENT_ID:          props.webClient.userPoolClientId,
        COGNITO_DOMAIN:              props.cognitoDomain,
        MICROSOFT_CLIENT_ID:         props.entraAppId,
        MICROSOFT_CLIENT_SECRET_ARN: props.entraScannerSecret.secretArn,
        WEB_REDIRECT_URI:            props.webRedirectUri,
      },
    });
    props.entraScannerSecret.grantRead(authDiscoverFn);
    authDiscoverFn.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'cognito-idp:DescribeIdentityProvider',
        'cognito-idp:CreateIdentityProvider',
        'cognito-idp:DescribeUserPoolClient',
        'cognito-idp:UpdateUserPoolClient',
      ],
      resources: [props.userPool.userPoolArn],
    }));

    const authRes = api.root.addResource('auth');
    authRes.addResource('discover-tenant').addMethod(
      'POST', new apigw.LambdaIntegration(authDiscoverFn),
    );

    // /v1/ai/connections — GitHub App install + listing
    const aiRes      = api.root.addResource('ai');
    // Export the /ai resource ID so CisoCopilotAi can import-and-extend it
    // (API Gateway forbids duplicate path segments under the same parent —
    // a 2nd stack calling addResource('ai') would 409 with AlreadyExists).
    // See docs/superpowers/specs/2026-06-10-ai-stack-extraction-design.md §5.a
    new cdk.CfnOutput(this, 'AiResourceId', {
      value:       aiRes.resourceId,
      exportName:  'CisoCopilotApi-AiResourceId',
      description: 'Consumed by CisoCopilotAi via Fn.importValue to extend /v1/ai/*',
    });
    const aiConns    = aiRes.addResource('connections');
    const aiConnId   = aiConns.addResource('{id}');
    const aiGithub   = aiConns.addResource('github');

    aiConns.addMethod( 'GET',    new apigw.LambdaIntegration(aiGithubFn), authedOpts);
    // DELETE /v1/ai/connections/{id} route removed 2026-06-08 for CFN-cap
    // relief — web revokeAIConnection had no callers (FINDINGS B
    // verified across web/src + ios). aiGithubFn handler still supports
    // DELETE; re-add the addMethod here if revoke UX is built.
    aiConnId.addResource('repos').addMethod(
      'GET', new apigw.LambdaIntegration(aiGithubFn), authedOpts,
    );
    aiGithub.addResource('install_url').addMethod(
      'POST', new apigw.LambdaIntegration(aiGithubFn), authedOpts,
    );
    aiGithub.addResource('complete').addMethod(
      'POST', new apigw.LambdaIntegration(aiGithubFn), authedOpts,
    );

    // /v1/ai/scans (unchanged) + /v1/entities/* (new) — entities_api Lambda.
    // /v1/ai/assets and /v1/ai/assets/{id} retired (replaced by /v1/entities*).
    const aiScans   = aiRes.addResource('scans');
    const aiScanId  = aiScans.addResource('{id}');
    aiScans.addMethod( 'POST', new apigw.LambdaIntegration(entitiesApiFn), authedOpts);
    aiScans.addMethod( 'GET',  new apigw.LambdaIntegration(entitiesApiFn), authedOpts);
    aiScanId.addMethod('GET',  new apigw.LambdaIntegration(entitiesApiFn), authedOpts);

    // /v1/ai/summary — AI Visibility v2 Slice 1 rollup (counts + top sources/people)
    aiRes.addResource('summary').addMethod(
      'GET', new apigw.LambdaIntegration(aiSummaryFn), authedOpts,
    );

    // /v1/ai/bom — CycloneDX-ML 1.6 AI-BOM export (AI Security Slice 1.2)
    aiRes.addResource('bom').addMethod(
      'GET', new apigw.LambdaIntegration(aiBomExportFn), authedOpts,
    );

    const entities     = api.root.addResource('entities');
    const entityId     = entities.addResource('{id}');
    entities.addMethod(    'GET', new apigw.LambdaIntegration(entitiesApiFn), authedOpts);
    entityId.addMethod(    'GET', new apigw.LambdaIntegration(entitiesApiFn), authedOpts);
    // /v1/entities/{id}/graph and /v1/entities/{id}/relationships routes
    // removed 2026-06-08 for CFN-cap relief — web functions
    // getEntityGraph + getEntityRelationships had no callers
    // (FINDINGS B verified across web/src + ios). Lambda handler in
    // entities_api still supports them; re-add the Resource/Method here
    // if a caller is added.

    // ========================================================================
    // V2-8 — GET /v1/scans/{scan_id} — scan progress (tier/status/phase/scope)
    // ========================================================================
    const scansStatusFn = new lambda.Function(this, 'ScansStatusFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'scans_status')),
      timeout:    cdk.Duration.seconds(10),
      memorySize: 256,
      environment: dbEnv,
    });
    props.dbCluster.grantDataApiAccess(scansStatusFn);

    const scansRes   = api.root.addResource('scans');
    new cdk.CfnOutput(this, 'ScansResourceId', {
      value:       scansRes.resourceId,
      exportName:  'CisoCopilotApi-ScansResourceId',
      description: 'Consumed by CisoCopilotAi via Fn.importValue to extend /v1/scans',
    });
    const scanById   = scansRes.addResource('{scan_id}');
    scanById.addMethod('GET', new apigw.LambdaIntegration(scansStatusFn), authedOpts);

    // ========================================================================
    // SP4 Phase 4a — chat_session (conversation CRUD + voice mint) + streaming
    //
    // Two Lambdas off the SAME code asset:
    //   ChatSessionFn — main.handler, on API Gateway REST, 7 routes.
    //   ChatStreamFn  — messages_stream.handler, Lambda Function URL with
    //                   RESPONSE_STREAM, serves only the streaming text turn.
    // Both share dbEnv + OpenAI/Anthropic secret access + USER_POOL_ID, so
    // they live here (not a separate stack) to avoid cross-stack imports.
    // ========================================================================
    const chatEnv = {
      ...dbEnv,
      OPENAI_SECRET_NAME:    props.openaiApiKeySecret.secretName,
      ANTHROPIC_SECRET_NAME: 'ciso-copilot/anthropic-api-key',
      ANTHROPIC_TITLE_MODEL: 'claude-haiku-4-5',
      USER_POOL_ID:          props.userPool.userPoolId,
    };
    // ChatSessionFn's code asset. The streaming-only files (app.py, run.sh,
    // messages_stream.py, tools_dispatch.py) live in the same source directory
    // but are NOT imported by main.handler — excluding them keeps
    // ChatSessionFn's asset hash (and thus its deployed artifact) unchanged
    // when the streaming rework adds/edits those files.
    const chatCodeAsset = lambda.Code.fromAsset(
      path.join(__dirname, '..', 'lambda', 'chat_session'),
      { exclude: [
        'app.py', 'run.sh', 'messages_stream.py', 'tools_dispatch.py',
        'requirements.txt',
        'tests', '__pycache__', '.pytest_cache', '*.pyc',
      ] },
    );
    const anthropicSecretRead = new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/anthropic-api-key*`],
    });

    const chatSessionFn = new lambda.Function(this, 'ChatSessionFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       chatCodeAsset,
      timeout:    cdk.Duration.seconds(30),
      memorySize: 512,
      environment: chatEnv,
    });
    props.dbCluster.grantDataApiAccess(chatSessionFn);
    props.openaiApiKeySecret.grantRead(chatSessionFn);
    chatSessionFn.addToRolePolicy(anthropicSecretRead);

    // /conversations — CRUD + per-id messages + voice mint.
    const conversationsRes = api.root.addResource('conversations');
    const conversationById = conversationsRes.addResource('{id}');
    conversationsRes.addMethod('POST', new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    conversationsRes.addMethod('GET',  new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    conversationById.addMethod('GET',    new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    conversationById.addMethod('PATCH',  new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    conversationById.addMethod('DELETE', new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    const conversationMessages = conversationById.addResource('messages');
    conversationMessages.addMethod('POST', new apigw.LambdaIntegration(chatSessionFn), authedOpts);
    conversationMessages.addResource('{message_id}').addMethod(
      'PATCH', new apigw.LambdaIntegration(chatSessionFn), authedOpts,
    );
    conversationById.addResource('voice').addMethod(
      'POST', new apigw.LambdaIntegration(chatSessionFn), authedOpts,
    );

    // Streaming text turn — Lambda Function URL, RESPONSE_STREAM.
    //
    // Managed Python runtimes CANNOT stream a response (AWS-confirmed), so
    // this Lambda runs the Lambda Web Adapter (LWA): a Starlette ASGI app
    // (app.py) is served by uvicorn, and the LWA layer proxies the Function
    // URL request to it. With InvokeMode=RESPONSE_STREAM on the Function URL
    // and AWS_LWA_INVOKE_MODE=response_stream, a Starlette StreamingResponse
    // is flushed chunk-by-chunk — real token-by-token SSE.
    //
    // The code asset is bundled SEPARATELY from ChatSessionFn's chatCodeAsset
    // so adding starlette+uvicorn here does not change ChatSessionFn's asset
    // hash. ChatSessionFn keeps its plain (unbundled) chatCodeAsset.
    //
    // LWA layer ARN: official AWS layer, account 753240598075, x86_64.
    const lwaLayer = lambda.LayerVersion.fromLayerVersionArn(
      this, 'LwaLayer',
      `arn:aws:lambda:${this.region}:753240598075:layer:LambdaAdapterLayerX86:27`,
    );
    const chatStreamAsset = lambda.Code.fromAsset(
      path.join(__dirname, '..', 'lambda', 'chat_session'),
      {
        bundling: {
          image: lambda.Runtime.PYTHON_3_12.bundlingImage,
          // Force linux/amd64 + manylinux x86_64 wheels. Without this, pip on
          // Apple-Silicon Macs installs the wrong-arch cryptography wheel
          // (pulled in by PyJWT[crypto]) and the Lambda fails JWT verification
          // with "_rust.abi3.so: cannot open shared object file". Same fix as
          // AiGithubFn above.
          platform: 'linux/amd64',
          command: [
            'bash', '-c',
            'pip install --no-cache-dir '
            + '--platform manylinux2014_x86_64 '
            + '--implementation cp '
            + '--python-version 3.12 '
            + '--only-binary=:all: '
            + '-r requirements.txt -t /asset-output && '
            + 'cp -au . /asset-output && '
            + 'chmod +x /asset-output/run.sh',
          ],
        },
      },
    );
    const chatStreamFn = new lambda.Function(this, 'ChatStreamFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      // LWA: the handler is the startup script that launches the web server.
      handler:    'run.sh',
      code:       chatStreamAsset,
      layers:     [lwaLayer],
      timeout:    cdk.Duration.seconds(60),   // Anthropic streaming is slower
      memorySize: 512,
      environment: {
        ...chatEnv,
        AWS_LAMBDA_EXEC_WRAPPER:  '/opt/bootstrap',
        AWS_LWA_INVOKE_MODE:      'response_stream',
        AWS_LWA_PORT:             '8080',
      },
    });
    props.dbCluster.grantDataApiAccess(chatStreamFn);
    chatStreamFn.addToRolePolicy(anthropicSecretRead);

    const chatStreamUrl = chatStreamFn.addFunctionUrl({
      authType:   lambda.FunctionUrlAuthType.NONE,
      invokeMode: lambda.InvokeMode.RESPONSE_STREAM,
      cors: {
        allowedOrigins: ALLOWED_WEB_ORIGINS,
        allowedMethods: [lambda.HttpMethod.POST],
        allowedHeaders: ['authorization', 'content-type'],
      },
    });

    // ========================================================================
    // Wow-demo Task 6 — POST /v1/tools/{tool_name} dispatcher
    // Task 8 — converted to container Lambda so it can shell out to npx for
    // the Anthropic-reference Slack + GitHub MCP servers.
    // ========================================================================
    const toolsFn = new lambda.DockerImageFunction(this, 'ToolsFn', {
      code: lambda.DockerImageCode.fromEcr(props.toolsLambdaRepo, { tagOrDigest: 'latest' }),
      // 60s covers Task 11's tail_lambda_logs_for_pattern, which polls
      // CloudWatch Logs Insights for up to 30s before returning.
      timeout:    cdk.Duration.seconds(60),
      memorySize: 1024,
      environment: {
        ...dbEnv,
        // Redirect HOME so anything (npm, msal, etc.) that writes to ~ uses /tmp.
        // Lambda's filesystem is read-only except for /tmp.
        HOME:                  '/tmp',
        NPM_CONFIG_CACHE:      '/tmp/.npm',
        ENTRA_TENANT_ID:       config.entraTenantId,
        ENTRA_CLIENT_ID:       config.entraClientId,
        ENTRA_CLIENT_SECRET:   config.entraClientSecret,
        // MCP servers installed via `npm install -g` land in /usr/local/bin —
        // call them directly to avoid npx's home-directory cache lookup.
        MCP_SLACK_COMMAND:     'mcp-server-slack',
        MCP_SLACK_FORWARD_ENV: 'SLACK_BOT_TOKEN,SLACK_TEAM_ID',
        SLACK_BOT_TOKEN:       process.env.SLACK_BOT_TOKEN ?? '',
        SLACK_TEAM_ID:         process.env.SLACK_TEAM_ID ?? '',
        // Task 9 — Atlassian MCP (JIRA)
        MCP_ATLASSIAN_COMMAND:     'mcp-atlassian',
        MCP_ATLASSIAN_FORWARD_ENV: 'JIRA_URL,JIRA_USERNAME,JIRA_API_TOKEN',
        JIRA_URL:                  process.env.JIRA_URL ?? '',
        JIRA_USERNAME:             process.env.JIRA_USERNAME ?? '',
        JIRA_API_TOKEN:            process.env.JIRA_API_TOKEN ?? '',
        // Task 10 — GitHub MCP
        MCP_GITHUB_COMMAND:           'mcp-server-github',
        MCP_GITHUB_FORWARD_ENV:       'GITHUB_PERSONAL_ACCESS_TOKEN',
        GITHUB_PERSONAL_ACCESS_TOKEN: process.env.GITHUB_PERSONAL_ACCESS_TOKEN ?? '',
        // MCP-namespaced tool dispatch (slack__send_message etc.) goes
        // through mcp_oauth.get_session → decrypt_token, which reads this.
        // Slack client creds for refresh are lazy-loaded from SSM by
        // session._ensure_provider_secrets.
        CONNECTOR_TOKENS_KEY_ARN: props.connectorTokensKey.keyArn,
      },
    });
    props.dbCluster.grantDataApiAccess(toolsFn);
    props.connectorTokensKey.grantEncryptDecrypt(toolsFn);
    toolsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ssm:GetParameter'],
      resources: [
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-secret`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-secret`,
      ],
    }));
    toolsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['kms:Decrypt'],
      resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`],
    }));

    // Task 11 — tail_lambda_logs_for_pattern needs CloudWatch Logs Insights
    toolsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['logs:StartQuery', 'logs:GetQueryResults'],
      resources: ['*'],
    }));

    const toolsRes = api.root.addResource('tools');
    toolsRes.addResource('{tool_name}').addMethod(
      'POST', new apigw.LambdaIntegration(toolsFn), authedOpts,
    );

    // ========================================================================
    // MCP Connectors Slice 1 — OAuth orchestration for Slack (+ future kinds).
    //
    // Bundled from the parent `lambda/` dir so both `connectors/` and
    // `_shared/mcp_oauth/` land in /asset-output side-by-side; the handler
    // imports `mcp_oauth.…` directly. Bundling on linux/amd64 with
    // manylinux2014_x86_64 wheels — same fix as AiGithubFn so the
    // cryptography wheel (pulled in by PyJWT[crypto]) matches Lambda's arch.
    //
    // HARD PREREQUISITE for synth: the two SSM SecureString params below must
    // exist in the target account, or `valueForStringParameter` resolves to a
    // CFN dynamic reference that the deploy will reject. KK creates them
    // out-of-band when registering the Slack OAuth app (see plan Task 15).
    // ========================================================================
    const connectorsFn = new lambda.Function(this, 'ConnectorsFn', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'connectors.main.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda'), {
        bundling: {
          image: lambda.Runtime.PYTHON_3_12.bundlingImage,
          platform: 'linux/amd64',
          command: [
            'bash', '-c',
            'pip install --no-cache-dir ' +
            '--platform manylinux2014_x86_64 ' +
            '--implementation cp ' +
            '--python-version 3.12 ' +
            '--only-binary=:all: ' +
            '-r connectors/requirements.txt -t /asset-output && ' +
            'cp -r connectors /asset-output/ && ' +
            'cp -r _shared/mcp_oauth /asset-output/',
          ],
        },
      }),
      timeout:    cdk.Duration.seconds(30),
      memorySize: 512,
      environment: {
        ...dbEnv,
        PKCE_VERIFIER_TABLE:      props.pkceVerifierTable.tableName,
        CONNECTOR_TOKENS_KEY_ARN: props.connectorTokensKey.keyArn,
        // SecureString SSM params can't be injected as Lambda env vars
        // (CFN type-system limitation). The Lambda fetches these at
        // module-import time via connectors/_secrets.py:
        //   /cisocopilot/connectors/state-jwt-secret
        //   /cisocopilot/connectors/slack/client-id
        //   /cisocopilot/connectors/slack/client-secret
        // apiBaseUrl already includes the /v1 stage (e.g. https://api.shasta.io/v1)
        CONNECTORS_REDIRECT_BASE: `${config.apiBaseUrl}/connectors`,
        WEB_BASE_URL:             config.appDomain,
      },
    });
    props.dbCluster.grantDataApiAccess(connectorsFn);
    props.connectorTokensKey.grantEncryptDecrypt(connectorsFn);
    props.pkceVerifierTable.grantReadWriteData(connectorsFn);
    // SSM:GetParameter + KMS:Decrypt for the three SSM-backed secrets
    // (state-jwt-secret + slack/client-id + slack/client-secret).
    connectorsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['ssm:GetParameter'],
      resources: [
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/state-jwt-secret`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/slack/client-secret`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-id`,
        `arn:aws:ssm:${this.region}:${this.account}:parameter/cisocopilot/connectors/google-workspace/client-secret`,
      ],
    }));
    connectorsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['kms:Decrypt'],
      // SSM SecureString defaults to the alias/aws/ssm AWS-managed KMS key.
      resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`],
    }));

    // /v1/connectors namespace.
    //   POST   /connect/{kind}     — Cognito-authed, returns authorize_url
    //   GET    /callback/{kind}    — UNAUTHED (state JWT is the gate; vendor hits this)
    //   DELETE /{conn_id}          — Cognito-authed, revoke connection
    //   GET    /me                 — Cognito-authed, list current user's connectors
    // CFN 500-resource limit means Slice 2's 7 admin connector routes can't
    // live in this stack. Existing user routes stay in CDK. Admin routes
    // (`/connectors/admin/slack/...` + `/connectors/connect/slack-workspace-bot`
    // + `/connectors/callback/slack-workspace-bot`) are managed OUT-OF-CDK
    // via aws apigateway CLI — see scripts/apigw-admin-routes-bootstrap.sh.
    // The Lambda's internal `_route` dispatcher handles all the patterns; CDK
    // here only wires the *parents* of those routes via existing resources
    // (`/connect/{kind}` catches `/connect/slack-workspace-bot` as a path
    // param value; same for `/callback/{kind}`).
    const connectorsRes = api.root.addResource('connectors');
    const connectorsConnect = connectorsRes.addResource('connect').addResource('{kind}');
    const connectorsCallback = connectorsRes.addResource('callback').addResource('{kind}');
    const connectorsMe = connectorsRes.addResource('me');
    const connectorsByConnId = connectorsRes.addResource('{conn_id}');

    connectorsConnect.addMethod('POST',  new apigw.LambdaIntegration(connectorsFn), authedOpts);
    // /callback/{kind} is NOT JWT-authed — state JWT in the query string is the gate.
    connectorsCallback.addMethod('GET',  new apigw.LambdaIntegration(connectorsFn));
    connectorsByConnId.addMethod('DELETE', new apigw.LambdaIntegration(connectorsFn), authedOpts);
    connectorsMe.addMethod('GET',        new apigw.LambdaIntegration(connectorsFn), authedOpts);

    // ========================================================================
    // Wow-demo Task 17 — forensic_callback Lambda
    // Triggered by one-time EventBridge rule scheduled by run_forensic_scan
    // (Task 12). Looks up tenant from conversation_id, fires APNs push with
    // the 'clean' result, then deletes the rule so EB doesn't accumulate stale
    // rules. PREREQUISITE: run `./build.sh` in lambda/forensic_callback/ before
    // `cdk deploy`. build.sh vendors _shared/push.py into dist/.
    // ========================================================================
    const forensicCallbackFn = new lambda.Function(this, 'ForensicCallbackFn', {
      functionName: 'ciso-copilot-forensic-callback',
      runtime:      lambda.Runtime.PYTHON_3_12,
      handler:      'main.handler',
      // Zip is built by lambda/forensic_callback/build.sh into dist/.
      code:         lambda.Code.fromAsset(
                      path.join(__dirname, '..', 'lambda', 'forensic_callback', 'dist', 'forensic_callback.zip')
                    ),
      timeout:      cdk.Duration.seconds(15),
      environment: {
        ...dbEnv,
        APNS_PLATFORM_APP_ARN: process.env.APNS_PLATFORM_APP_ARN ?? '',
      },
    });
    props.dbCluster.grantDataApiAccess(forensicCallbackFn);
    // Allow EventBridge to invoke this Lambda.
    forensicCallbackFn.grantInvoke(new iam.ServicePrincipal('events.amazonaws.com'));
    // Push via SNS.
    forensicCallbackFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['sns:CreatePlatformEndpoint', 'sns:Publish'],
      resources: ['*'],
    }));

    // Wire the ARN into ToolsFn so run_forensic_scan can schedule against it.
    toolsFn.addEnvironment('FORENSIC_CALLBACK_FN_ARN', forensicCallbackFn.functionArn);
    // ToolsFn needs EB put/delete-rule permissions to schedule + clean up rules.
    toolsFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   [
        'events:PutRule',
        'events:PutTargets',
        'events:RemoveTargets',
        'events:DeleteRule',
      ],
      resources: ['*'],
    }));
    // ToolsFn also needs to pass the Lambda's role to EventBridge.
    forensicCallbackFn.grantInvoke(toolsFn);

    new cdk.CfnOutput(this, 'ForensicCallbackFnName', { value: forensicCallbackFn.functionName });
    new cdk.CfnOutput(this, 'ApiUrl',           { value: api.url });
    new cdk.CfnOutput(this, 'EntraCallbackUrl', { value: entraCallbackUrl });
    new cdk.CfnOutput(this, 'GcpScriptUrl',     { value: gcpScriptUrl });
    new cdk.CfnOutput(this, 'ChatStreamUrl',    { value: chatStreamUrl.url });
  }
}
