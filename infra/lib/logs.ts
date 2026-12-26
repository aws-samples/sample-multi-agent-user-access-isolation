import * as cdk from 'aws-cdk-lib';
import { LogGroup, RetentionDays } from 'aws-cdk-lib/aws-logs';
import { Construct } from 'constructs';

/** Kept for a month and removed with the stack. A log group that Lambda creates by itself does neither. */
export const logs = (scope: Construct, id: string) =>
  new LogGroup(scope, id, { retention: RetentionDays.ONE_MONTH, removalPolicy: cdk.RemovalPolicy.DESTROY });
