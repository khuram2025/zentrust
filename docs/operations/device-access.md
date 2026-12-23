# How long devices keep their access

## Devices of users

A device that a user enrolls keeps its access for 180 days. Change the time, or turn it off with 0, under **System, Sign-in, Enrolling devices**. A new time applies to devices that enroll or are renewed after it.

When the time is over, the device stays enrolled and connected to the controller, but it has no peers and no other device reaches it. The client says that the access ended.

The user renews it under **My devices** by signing in to the console. An administrator with the devices permission renews it on the device's **Settings** tab. Access returns within seconds, with the same address, networks and tags. A renewal shows that someone still has the account and wants the device. It does not replace the device's keys. To replace the keys, remove the device and enroll it again.

The overview lists devices whose access ends within seven days, and [notifications](notifications.md) can say so.

## Servers

A device that enrolls with a setup key has no user and its access has no end. For any other machine nobody signs in from, choose **Never end** on its **Settings** tab.

## Devices enrolled before 0.0.60

They keep their access without an end after the update. **Apply to devices enrolled earlier** gives them one, counted from that day. It leaves out devices without a user, devices set to never end, and gateways with approved routes.

## Temporary devices

For containers and test machines, make a setup key with **Remove its devices after an hour offline**. The controller deletes such a device once it has been offline for an hour without a break. The time starts again when the controller restarts. The activity log records each removal. A removed device has to enroll again.

## Older clients

The controller enforces the end, so it holds for every client version. A client older than 0.0.60 shows that it waits for approval instead of saying that the access ended.
