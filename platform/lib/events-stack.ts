import * as cdk from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as rds from 'aws-cdk-lib/aws-rds';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as sqsEventSource from 'aws-cdk-lib/aws-lambda-event-sources';
import { Construct } from 'constructs';
import * as path from 'path';
import { config } from './config';

interface EventsStackProps extends cdk.StackProps {
  dbCluster: rds.DatabaseCluster;
  // KMS key for decrypting OAuth tokens stored in tenant_bot_connectors.
  // The Workspace audit poller pulls Gemini activities using a per-bot
  // access token; decrypting it requires kms:Decrypt on this key.
  connectorTokensKey: kms.IKey;
}

/// Real-time event pipeline. Customer AWS accounts forward GuardDuty /
/// Inspector / Security Hub / CloudTrail / AWS Config events to our central
/// EventBridge bus (cross-account PutEvents — permissions added per-tenant
/// by the onboarding Lambda). A single router Lambda fan-targets every
/// event: normalize → write to Aurora → archive to S3 raw → evaluate push
/// rules → fire APNs for critical.
///
/// Firehose is deliberately omitted for Phase A — we add it when volume
/// requires buffering. Sub-100/s the Lambda + Aurora Data API path is fine.
export class EventsStack extends cdk.Stack {
  public readonly eventBus: events.EventBus;
  public readonly rawEventsBucket: s3.Bucket;
  public readonly routerFn: lambda.Function;
  public readonly enrichmentQueue: sqs.Queue;
  public readonly enrichmentDlq:   sqs.Queue;
  public readonly spendCapTable:   dynamodb.Table;

  constructor(scope: Construct, id: string, props: EventsStackProps) {
    super(scope, id, props);

    // ============================================================
    // Central event bus
    // ============================================================
    this.eventBus = new events.EventBus(this, 'CentralEventBus', {
      eventBusName: 'ciso-copilot-events',
    });

    // ============================================================
    // Raw event archive — every event, partitioned by date in S3
    // ============================================================
    this.rawEventsBucket = new s3.Bucket(this, 'RawEventsBucket', {
      bucketName:        `ciso-copilot-raw-events-${this.account}`,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption:        s3.BucketEncryption.S3_MANAGED,
      enforceSSL:        true,
      removalPolicy:     cdk.RemovalPolicy.RETAIN,
      lifecycleRules: [
        {
          id:          'tier-down-aged-events',
          transitions: [
            { storageClass: s3.StorageClass.INFREQUENT_ACCESS,        transitionAfter: cdk.Duration.days(30)  },
            { storageClass: s3.StorageClass.GLACIER_INSTANT_RETRIEVAL, transitionAfter: cdk.Duration.days(90) },
          ],
        },
      ],
    });

    // ============================================================
    // Router Lambda — every event from the central bus lands here
    // ============================================================
    this.routerFn = new lambda.Function(this, 'EventRouter', {
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'main.handler',
      code:    lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'event_router')),
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      environment: {
        DB_CLUSTER_ARN:    props.dbCluster.clusterArn,
        DB_SECRET_ARN:     props.dbCluster.secret!.secretArn,
        DB_NAME:           'ciso_copilot',
        RAW_EVENTS_BUCKET: this.rawEventsBucket.bucketName,
        APNS_KEY_SECRET_NAME:    'ciso-copilot/apns-key-p8',
        APNS_CONFIG_SECRET_NAME: 'ciso-copilot/apns-config',
      },
    });

    props.dbCluster.grantDataApiAccess(this.routerFn);
    this.rawEventsBucket.grantWrite(this.routerFn);
    this.routerFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/*`],
    }));

    this.routerFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['sns:CreatePlatformEndpoint', 'sns:Publish'],
      resources: ['*'],
    }));

    // APNs Platform Application ARN — provisioned once via CLI (requires .p8 contents that
    // cannot safely live in CDK source). The ARN is stable and non-secret; read from
    // platform/.env so the repo stays operator-agnostic.
    this.routerFn.addEnvironment('APNS_PLATFORM_APPLICATION_ARN', config.apnsPlatformAppArn);

    // ============================================================
    // SOC enrichment queue (DLQ + main) — router enqueues, soc_enrichment consumes
    // ============================================================
    this.enrichmentDlq = new sqs.Queue(this, 'SocEnrichmentDlq', {
      queueName:       'soc-enrichment-dlq',
      retentionPeriod: cdk.Duration.days(14),
    });
    this.enrichmentQueue = new sqs.Queue(this, 'SocEnrichmentQueue', {
      queueName:         'soc-enrichment-queue',
      visibilityTimeout: cdk.Duration.seconds(120),
      deadLetterQueue:   { queue: this.enrichmentDlq, maxReceiveCount: 3 },
    });

    // ============================================================
    // Per-tenant daily LLM spend counter (cents) — also used for push rate-limit (different sort-key prefix)
    // ============================================================
    this.spendCapTable = new dynamodb.Table(this, 'SocLlmSpendDaily', {
      tableName: 'soc_llm_spend_daily',
      partitionKey: { name: 'tenant_id', type: dynamodb.AttributeType.STRING },
      sortKey:      { name: 'day',       type: dynamodb.AttributeType.STRING },
      billingMode:  dynamodb.BillingMode.PAY_PER_REQUEST,
      timeToLiveAttribute: 'expires_at',
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Grant router permission to enqueue + read/write spend counters
    this.enrichmentQueue.grantSendMessages(this.routerFn);
    this.routerFn.addEnvironment('ENRICHMENT_QUEUE_URL', this.enrichmentQueue.queueUrl);
    this.routerFn.addEnvironment('SPEND_CAP_TABLE_NAME', this.spendCapTable.tableName);
    this.spendCapTable.grantReadWriteData(this.routerFn);

    // ============================================================
    // SOC enrichment Lambda — consumes the queue
    // ============================================================
    const enrichmentFn = new lambda.Function(this, 'SocEnrichmentFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'soc_enrichment', 'dist', 'soc_enrichment.zip')),
      timeout:    cdk.Duration.seconds(90),
      memorySize: 1024,
      environment: {
        DB_CLUSTER_ARN:            props.dbCluster.clusterArn,
        DB_SECRET_ARN:             props.dbCluster.secret!.secretArn,
        DB_NAME:                   'ciso_copilot',
        SPEND_CAP_TABLE_NAME:      this.spendCapTable.tableName,
        SOC_ENRICHMENT_LLM_MODEL:  'claude-sonnet-4-6',
        ANTHROPIC_API_KEY_SECRET_NAME: 'ciso-copilot/anthropic-api-key',
      },
    });
    props.dbCluster.grantDataApiAccess(enrichmentFn);
    this.spendCapTable.grantReadWriteData(enrichmentFn);
    enrichmentFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/anthropic-api-key*`],
    }));
    enrichmentFn.addEnvironment('GREYNOISE_API_KEY_SECRET_NAME', 'ciso-copilot/greynoise-api-key');
    enrichmentFn.addToRolePolicy(new iam.PolicyStatement({
      actions:   ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:${this.region}:${this.account}:secret:ciso-copilot/greynoise-api-key*`],
    }));
    enrichmentFn.addEventSource(new sqsEventSource.SqsEventSource(this.enrichmentQueue, {
      batchSize: 5,
      maxBatchingWindow: cdk.Duration.seconds(2),
      reportBatchItemFailures: true,
    }));
    new cdk.CfnOutput(this, 'SocEnrichmentFnName', { value: enrichmentFn.functionName });

    // ============================================================
    // SOC Slice 1c — TI feed cron Lambdas
    // ============================================================
    const tiFeedEnv = {
      DB_CLUSTER_ARN: props.dbCluster.clusterArn,
      DB_SECRET_ARN:  props.dbCluster.secret!.secretArn,
      DB_NAME:        'ciso_copilot',
    };

    const tiFeedAbusechFn = new lambda.Function(this, 'TiFeedAbusechFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'ti_feed_abusech', 'dist', 'ti_feed_abusech.zip')),
      timeout:    cdk.Duration.minutes(2),
      memorySize: 512,
      environment: tiFeedEnv,
    });
    props.dbCluster.grantDataApiAccess(tiFeedAbusechFn);

    const tiFeedKevFn = new lambda.Function(this, 'TiFeedKevFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'ti_feed_kev', 'dist', 'ti_feed_kev.zip')),
      timeout:    cdk.Duration.minutes(2),
      memorySize: 512,
      environment: tiFeedEnv,
    });
    props.dbCluster.grantDataApiAccess(tiFeedKevFn);

    const tiFeedTorFn = new lambda.Function(this, 'TiFeedTorFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'main.handler',
      code:       lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'ti_feed_tor', 'dist', 'ti_feed_tor.zip')),
      timeout:    cdk.Duration.minutes(2),
      memorySize: 512,
      environment: tiFeedEnv,
    });
    props.dbCluster.grantDataApiAccess(tiFeedTorFn);

    new events.Rule(this, 'TiFeedAbusechSchedule', {
      ruleName:    'ti-feed-abusech-hourly',
      description: 'Hourly abuse.ch Feodo + ThreatFox ETL into threat_indicators.',
      schedule:    events.Schedule.rate(cdk.Duration.hours(1)),
      targets:     [new targets.LambdaFunction(tiFeedAbusechFn)],
    });

    new events.Rule(this, 'TiFeedKevSchedule', {
      ruleName:    'ti-feed-kev-daily',
      description: 'Daily CISA KEV ETL into threat_indicators.',
      schedule:    events.Schedule.rate(cdk.Duration.hours(24)),
      targets:     [new targets.LambdaFunction(tiFeedKevFn)],
    });

    new events.Rule(this, 'TiFeedTorSchedule', {
      ruleName:    'ti-feed-tor-hourly',
      description: 'Hourly Tor exit list ETL into threat_indicators.',
      schedule:    events.Schedule.rate(cdk.Duration.hours(1)),
      targets:     [new targets.LambdaFunction(tiFeedTorFn)],
    });

    // AI Security Slice 1.3 — Bedrock daily high-volume rollup.
    // Fires once a day at 00:05 UTC. Dispatches into event_router with
    // a synthetic detail-type; the router's _handle_bedrock_daily_rollup
    // branch scans yesterday's bedrock_invocation rollup entities and
    // emits aws_bedrock_invoke_high_volume findings above the threshold.
    new events.Rule(this, 'BedrockDailyRollupSchedule', {
      ruleName:    'bedrock-daily-rollup',
      description: 'Daily rollup that emits aws_bedrock_invoke_high_volume above threshold.',
      schedule:    events.Schedule.cron({ minute: '5', hour: '0' }),
      targets: [
        new targets.LambdaFunction(this.routerFn, {
          event: events.RuleTargetInput.fromObject({
            'detail-type': 'shasta.scheduled.bedrock_daily_rollup',
          }),
        }),
      ],
    });

    // ============================================================
    // GCP Vertex audit poller — every 5 min
    // Polls Cloud Logging for aiplatform.googleapis.com audit logs and
    // publishes Vertex Audit Activity events to the central bus. The
    // FanToRouter rule above auto-routes them to event_router — no
    // dedicated rule needed.
    //
    // Bundling preserves the gcp_vertex_audit_poller/ package dir so
    // `from gcp_vertex_audit_poller import normalize` resolves at runtime
    // (the standard CDK fromAsset flattens, which would break the import —
    // see CLAUDE.md "Lambda packaging" gotcha).
    //
    // Spec: docs/superpowers/specs/2026-06-14-google-aispm-coverage-design.md §7
    // ============================================================
    const vertexPollerFn = new lambda.Function(this, 'GcpVertexAuditPollerFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'gcp_vertex_audit_poller.main.handler',
      code:       lambda.Code.fromAsset(
        path.join(__dirname, '..', 'lambda', 'gcp_vertex_audit_poller'),
        {
          bundling: {
            image: lambda.Runtime.PYTHON_3_12.bundlingImage,
            // Force x86_64 manylinux wheels — google-auth transitively pulls
            // cryptography for JWT signing. Without this, ARM Mac dev machines
            // pull ARM64 wheels and the Lambda's x86_64 runtime can't load
            // _rust.abi3.so at cold start. Same fix as Workspace poller (408315a).
            platform: 'linux/amd64',
            command: [
              'bash', '-c',
              [
                'pip install --no-cache-dir ' +
                  '--platform manylinux2014_x86_64 ' +
                  '--implementation cp ' +
                  '--python-version 3.12 ' +
                  '--only-binary=:all: ' +
                  '-r requirements.txt -t /asset-output',
                'mkdir -p /asset-output/gcp_vertex_audit_poller',
                'cp __init__.py main.py normalize.py /asset-output/gcp_vertex_audit_poller/',
              ].join(' && '),
            ],
          },
        },
      ),
      timeout:    cdk.Duration.minutes(5),
      memorySize: 512,
      // Reserved concurrency intentionally NOT set: account-level
      // UnreservedConcurrentExecution cannot drop below 10. With a 5-min
      // schedule and timeout=5min, overlap is rare; the audit-log query
      // is read-only and the cursor is the last write per tick, so a
      // duplicate tick at worst re-publishes a few entries (event_router
      // de-dupes on insert_id).
      environment: {
        ...tiFeedEnv,
        CENTRAL_EVENT_BUS_ARN: this.eventBus.eventBusArn,
      },
    });
    props.dbCluster.grantDataApiAccess(vertexPollerFn);
    this.eventBus.grantPutEventsTo(vertexPollerFn);

    new events.Rule(this, 'GcpVertexAuditPollerSchedule', {
      ruleName:    'gcp-vertex-audit-poller-5min',
      description: 'Polls Cloud Logging every 5 min for Vertex audit events.',
      schedule:    events.Schedule.rate(cdk.Duration.minutes(5)),
      targets:     [new targets.LambdaFunction(vertexPollerFn)],
    });

    new cdk.CfnOutput(this, 'GcpVertexAuditPollerFnName',
      { value: vertexPollerFn.functionName });

    // ============================================================
    // Gemini Workspace audit poller — every 5 min
    // EventBridge-scheduled. Iterates active Workspace connectors,
    // decrypts the per-bot OAuth access token, queries the Admin SDK
    // Reports API for Gemini activities since the per-bot cursor, and
    // publishes each item to the central bus. The FanToRouter rule
    // below catches them and feeds event_router.
    //
    // Bundles from the parent `lambda/` dir so `_shared/mcp_oauth/`
    // lands in /asset-output alongside `gemini_workspace_audit_poller/`
    // — the handler imports `mcp_oauth.crypto` for KMS decryption.
    //
    // Spec: docs/superpowers/specs/2026-06-14-google-aispm-coverage-design.md §8
    // ============================================================
    const workspacePollerFn = new lambda.Function(this, 'GeminiWorkspaceAuditPollerFn', {
      runtime:    lambda.Runtime.PYTHON_3_12,
      handler:    'gemini_workspace_audit_poller.main.handler',
      code:       lambda.Code.fromAsset(
        path.join(__dirname, '..', 'lambda'),
        {
          bundling: {
            image: lambda.Runtime.PYTHON_3_12.bundlingImage,
            // Force x86_64 manylinux wheels — same pattern as connectors Lambda.
            // Without this, ARM Mac dev machines pull ARM64 wheels for native
            // deps (cryptography's _rust.abi3.so, etc.) and the Lambda's
            // x86_64 runtime can't load them at cold start.
            platform: 'linux/amd64',
            command: [
              'bash', '-c',
              [
                'pip install --no-cache-dir ' +
                  '--platform manylinux2014_x86_64 ' +
                  '--implementation cp ' +
                  '--python-version 3.12 ' +
                  '--only-binary=:all: ' +
                  '-r gemini_workspace_audit_poller/requirements.txt -t /asset-output',
                'cp -r gemini_workspace_audit_poller /asset-output/',
                'cp -r _shared/mcp_oauth /asset-output/',
              ].join(' && '),
            ],
          },
        },
      ),
      timeout:    cdk.Duration.minutes(5),
      memorySize: 512,
      environment: {
        ...tiFeedEnv,
        CENTRAL_EVENT_BUS_ARN:    this.eventBus.eventBusArn,
        CONNECTOR_TOKENS_KEY_ARN: props.connectorTokensKey.keyArn,
      },
    });
    props.dbCluster.grantDataApiAccess(workspacePollerFn);
    this.eventBus.grantPutEventsTo(workspacePollerFn);
    props.connectorTokensKey.grantDecrypt(workspacePollerFn);

    new events.Rule(this, 'GeminiWorkspaceAuditPollerSchedule', {
      ruleName:    'gemini-workspace-audit-poller-5min',
      description: 'Polls Workspace Admin SDK Reports API every 5 min for Gemini events.',
      schedule:    events.Schedule.rate(cdk.Duration.minutes(5)),
      targets:     [new targets.LambdaFunction(workspacePollerFn)],
    });

    new cdk.CfnOutput(this, 'GeminiWorkspaceAuditPollerFnName',
      { value: workspacePollerFn.functionName });

    // ============================================================
    // Scan history retention pruner — nightly cron(0 3 * * ? *)
    // Keeps the last 10 completed/partial scans per tenant in both
    // scan_summaries + findings_snapshots. Idempotent.
    // Spec: docs/superpowers/specs/2026-06-13-scan-history-picker-design.md §5.6
    // ============================================================
    const scanHistoryPrunerFn = new lambda.Function(this, 'ScanHistoryPrunerFn', {
      runtime:     lambda.Runtime.PYTHON_3_12,
      handler:     'main.handler',
      code:        lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'scan_history_pruner')),
      timeout:     cdk.Duration.minutes(5),
      memorySize:  256,
      environment: tiFeedEnv,
    });
    props.dbCluster.grantDataApiAccess(scanHistoryPrunerFn);

    new events.Rule(this, 'ScanHistoryPrunerSchedule', {
      ruleName:    'scan-history-pruner-nightly',
      description: 'Nightly prune: keep last 10 completed/partial scans per tenant.',
      schedule:    events.Schedule.expression('cron(0 3 * * ? *)'),
      targets:     [new targets.LambdaFunction(scanHistoryPrunerFn)],
    });

    new cdk.CfnOutput(this, 'TiFeedAbusechFnName', { value: tiFeedAbusechFn.functionName });
    new cdk.CfnOutput(this, 'TiFeedKevFnName',     { value: tiFeedKevFn.functionName });
    new cdk.CfnOutput(this, 'TiFeedTorFnName',     { value: tiFeedTorFn.functionName });

    // ============================================================
    // Fan every event from the central bus into the router Lambda
    // ============================================================
    new events.Rule(this, 'FanToRouter', {
      eventBus:    this.eventBus,
      ruleName:    'fan-all-to-router',
      description: 'Catch-all: every event on the central bus routes through the Lambda.',
      eventPattern: {
        // Pattern matches if the event has *any* account — i.e. everything.
        account: [{ 'exists': true } as any],
      },
      targets: [new targets.LambdaFunction(this.routerFn)],
    });

    new cdk.CfnOutput(this, 'EventBusArn',          { value: this.eventBus.eventBusArn });
    new cdk.CfnOutput(this, 'EventBusName',         { value: this.eventBus.eventBusName });
    new cdk.CfnOutput(this, 'RawEventsBucketName',  { value: this.rawEventsBucket.bucketName });
    new cdk.CfnOutput(this, 'EventRouterFnName',    { value: this.routerFn.functionName });
    new cdk.CfnOutput(this, 'EnrichmentQueueUrl',  { value: this.enrichmentQueue.queueUrl });
    new cdk.CfnOutput(this, 'EnrichmentDlqUrl',    { value: this.enrichmentDlq.queueUrl });
    new cdk.CfnOutput(this, 'SpendCapTableName',   { value: this.spendCapTable.tableName });
  }
}
