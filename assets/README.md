# Assets

Art, icons and images for Home Castle.

- `celebration.png`: the approved celebration pose, a chibi girl jumping beside a finished pastel tower. Used as the README hero. Not shown inside the app yet.
- `concept/chibi-builder-concept.jpg`: concept art for the planned castle-building progress character, a cute chibi builder girl shown idle, hauling a block, straining, celebrating and shrugging after an oops. Shown lower on the README as "Meet your builder."

## Planned: chibi builder poses

The progress character is **planned and not in the app yet**. Planned contents:

```
assets/builder/
  idle.png         sitting on a finished block, swinging legs
  haul.png         carrying a block to the tower
  strain.png       tugging a block that won't budge, sweat drops
  celebrate.png    arms up, flag on the tower
  oops.png         sheepish shrug after a toppled block
```

Each pose will be a small transparent PNG, with motion (bobbing, blocks sliding, sweat drops, confetti) done in CSS and JavaScript in the chat UI. A "Reduce motion" setting will swap her for a plain progress bar.
