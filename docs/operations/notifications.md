# Notifications, history and forwarding

## Hear about problems without the console

**System, Integrations, Notifications** sends what needs an administrator to a webhook, by email, or both. Only owners change it. Set the console address under **System, Sign-in** first, so that messages carry links that work.

| Notification | When |
| --- | --- |
| Device blocked | A device is quarantined, or a failed health check limits its access |
| Gateway down | A device that carries approved routes is offline for two minutes, or its route check fails |
| Approval waiting | A new device, a network member, a route, an access request or a policy change waits |
| Rule ending | Seven days before a firewall rule ends, and one day before |
| Access ending | Seven days before a device's access ends, one day before, and when it has ended |
| License ending | Fourteen days before the license ends, three days before, and when it has ended |
| Backup failed | The latest run of the appliance's daily backup failed |
| Backup missed | No backup was made for 26 hours |
| Storage low | Free space on a volume of the appliance falls below its limit, and again when it is almost full |
| Update expiring | Seven days before a signed update that waits expires, one day before, and when it has expired |
| Appliance silent | The appliance has not reported its state for ten minutes |

The controller looks every 30 seconds and sends everything new in one message for each channel. Each matter is sent once. If it goes away and returns within ten minutes, it counts as the same matter and nothing more is sent. For a blocked device, a gateway, a backup, storage and a silent appliance, a second message says that it is over, ten minutes after it ended. For a license and an update, the second message says that it was renewed, installed or replaced.

A channel that fails is tried again after one minute, then less often, up to every 30 minutes. The reason is shown beside the channel. **Recent notifications** lists what was recorded in the last 30 days, also when no channel is set up.

The controller cannot report that it is down itself. [Watch it from outside](monitoring.md#watch-the-controller-from-outside).

### What the appliance needs

**System, Appliance, Maintenance** shows the same matters with what to do about each, without any channel. **Overview** lists those that need someone. The controller judges a report that the appliance writes every minute:

| What | When it needs someone |
| --- | --- |
| Latest backup run | It failed. It counts as failed until a newer backup exists, also after a restart. The reason is in `journalctl -u zentrust-backup` |
| Daily backup | The newest file in `/var/backups/zentrust` is older than 26 hours. A new appliance has 26 hours for its first backup, and one that was off has an hour to catch up |
| Free storage | Less than 15% or 10 GiB is free, whichever is less, and almost full below 5% or 3 GiB, whichever is less. It is almost full below 1 GiB in any case. It is over once a fifth more than the first limit is free |
| License | As the cloud last said. After a day without contact, the date of the last contact is shown |
| Signed update | As the latest check for updates found. A check counts for seven days |

**Unknown** means that the appliance could not tell, for example because its report is missing, damaged, old or dated in the future. Unknown is not sent as a problem of its own, except that the appliance is silent. A matter that is open stays open while its state is unknown, so that silence never looks like a recovery.

After an update, the kinds that are new are on, also when others were turned off before.

### Webhook

The controller sends a `POST` with JSON over HTTPS. `text` holds the message, which is the field Slack and Mattermost show. Your own service can read `notices`:

```json
{
  "source": "zentrust",
  "text": "The gateway office is offline. It carries 10.1.0.0/16. https://zentrust.example.com:9443/routing?tab=gateways",
  "notices": [
    { "kind": "gateway_down", "title": "The gateway office is offline. It carries 10.1.0.0/16.", "at": 1798000000, "over": false, "link": "/routing?tab=gateways" }
  ]
}
```

Any status from 200 to 299 means that it was taken. The address is treated as a secret: the console and the activity log only show its host.

### Email

The controller signs in to your mail server with STARTTLS or TLS. The connection without protection is for a relay inside your network and takes no password. A saved password is only used for the server, port and username it was saved with.

Messages hold the names of devices, users, rules and networks, and the addresses of routes. Choose recipients who may see them.

## The flow log at your SIEM

**System, Integrations, SIEM forwarding** has a switch for the flow log. From the moment it is on, each row of the flow log follows the activity log to the collector as a syslog message with the id `flow`. It holds the action, addresses, protocol and port, and a JSON body with device names, the rule and the count.

Which connections are logged is decided by the rules and by the flow log settings. Unlike the activity log, the flow log can have gaps: rows that are deleted before the collector is reachable again are not sent.

## History on the overview

**Overview** shows four charts for the last day or two weeks: devices online, devices needing attention, traffic between devices, and refused connections. Device counts are averages of samples taken every five minutes. Traffic is what clients report to have sent to each other. Refused connections need flow reporting to be on. A gap means that the controller was not running.
