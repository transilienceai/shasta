#!/usr/bin/env node
import 'dotenv/config';
import * as cdk from 'aws-cdk-lib';
import { config } from '../lib/config';
import { NetworkStack } from '../lib/network-stack';
import { DataStack } from '../lib/data-stack';
import { AuthStack } from '../lib/auth-stack';
import { EcrStack } from '../lib/ecr-stack';
import { StaticStack } from '../lib/static-stack';
import { EventsStack } from '../lib/events-stack';
import { ScanStack } from '../lib/scan-stack';
import { ApiStack } from '../lib/api-stack';
import { AiStack } from '../lib/ai-stack';

const app = new cdk.App();

const env = {
  account: process.env.CDK_DEFAULT_ACCOUNT,
  region:  config.awsRegion,
};

// Foundations
const network = new NetworkStack(app, 'CisoCopilotNetwork', { env });
const data    = new DataStack(app, 'CisoCopilotData', { env, vpc: network.vpc });
const auth    = new AuthStack(app, 'CisoCopilotAuth', { env, dbCluster: data.cluster });

// Phase A infra (API depends on these)
const ecrStack    = new EcrStack(app, 'CisoCopilotEcr', { env });
const staticStack = new StaticStack(app, 'CisoCopilotStatic', { env });
const eventsStack = new EventsStack(app, 'CisoCopilotEvents', {
  env,
  dbCluster:          data.cluster,
  connectorTokensKey: data.connectorTokensKey,
});
const scanStack   = new ScanStack(app, 'CisoCopilotScan', {
  env,
  vpc:                   network.vpc,
  dbCluster:             data.cluster,
  shastaRunnerRepo:      ecrStack.shastaRunner,
  shastaRunnerAzureRepo: ecrStack.shastaRunnerAzure,
  shastaRunnerEntraRepo: ecrStack.shastaRunnerEntra,
  shastaRunnerGcpRepo:   ecrStack.shastaRunnerGcp,
  aiScannerRepo:         ecrStack.aiScanner,
  autonomousBroadcastQueue:     data.autonomousBroadcastQueue,
  autonomousBroadcastSeenTable: data.autonomousBroadcastSeenTable,
  connectorTokensKey:           data.connectorTokensKey,
});

// API last — references events bus + CDN domain + shasta-runner Lambdas
new ApiStack(app, 'CisoCopilotApi', {
  env,
  userPool:           auth.userPool,
  userPoolClient:     auth.userPoolClient,
  webClient:          auth.webClient,
  dbCluster:          data.cluster,
  eventBus:           eventsStack.eventBus,
  cdnDistribution:    staticStack.cdnDistribution,
  shastaRunnerEntra:  scanStack.shastaRunnerEntra,
  toolsLambdaRepo:    ecrStack.toolsLambda,
  scanCluster:                 scanStack.scanCluster,
  // Use plain strings for the task-def family + role ARNs to avoid a
  // cross-stack CloudFormation export on the revision ARN (which changes on
  // every task-def update and can't be updated while the ApiStack imports it).
  // Family name is hardcoded (matches ScanStack's `family:` field).
  // Role ARNs are read from the ScanStack properties — IAM role ARNs are
  // stable (don't change on task-def revision) and their exports already exist
  // in the deployed stack.
  scanTaskDefFamily:           'ciso-copilot-aws-scan',
  scanTaskDefTaskRoleArn:      scanStack.scanTaskDef.taskRole.roleArn,
  scanTaskDefExecutionRoleArn: scanStack.scanTaskDef.executionRole!.roleArn,
  azureScanTaskDefFamily:           'ciso-copilot-azure-scan',
  gcpScanTaskDefFamily:             'ciso-copilot-gcp-scan',
  vpc:                     network.vpc,
  scanTaskSecurityGroupId: scanStack.scanTaskSecurityGroupId,
  entraAppId:         config.entraClientId,
  entraScannerSecret: scanStack.entraScannerSecret,
  openaiApiKeySecret: scanStack.openaiApiKeySecret,
  aiScanQueue:        scanStack.aiScanQueue,
  cognitoDomain:      `ciso-copilot.auth.${config.awsRegion}.amazoncognito.com`,
  webRedirectUri:     config.webRedirectUri,
  connectorTokensKey: data.connectorTokensKey,
  pkceVerifierTable:  data.pkceVerifierTable,
  autonomousBroadcastQueue: data.autonomousBroadcastQueue,
});

// AI-domain extension stack — shares the CisoCopilotApi RestApi via cross-stack
// import. New AI Lambdas (Sub-slice 1.4+) land here to dodge CisoCopilotApi's
// 500-resource CFN cap. See docs/superpowers/specs/2026-06-10-ai-stack-extraction-design.md.
const aiStack = new AiStack(app, 'CisoCopilotAi', {
  env,
  vpc:       network.vpc,
  dbCluster: data.cluster,
  userPool:  auth.userPool,
});
// CisoCopilotAi imports CFN exports from CisoCopilotApi; CDK auto-detects
// the dependency from Fn.importValue, but addDependency makes it explicit
// and protects against future export-name drift.
aiStack.addDependency(app.node.findChild('CisoCopilotApi') as cdk.Stack);
